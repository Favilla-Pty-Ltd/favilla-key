// The Nostr link, through a relay run here (NIP-01: EVENT, REQ, CLOSE; signatures checked, filters matched):
// 1. The computer shows its link code; the phone links it from Settings and sends its job.
// 2. An unknown phone: the computer shows the job and waits; "Search it and link this phone".
// 3. Searched on the card (SwiftShader), answered over Nostr; the phone checks it and makes the request; the
//    ESP32's deposit check, the KEY's code and Bitcoin Core take it; the relay held only gift wraps.
// 4. A linked phone's next job (vault 8) is searched with no click.
// 5. With the computer not answering, a stranger's answer and the computer's wrong one are not taken; its right one is.
// 6. Stopped, sent again, thrown away: no job is searched twice, even when the computer's page is opened again.
const { chromium } = require('playwright'); const fs = require('fs'); const { execFileSync } = require('child_process');
const WebSocket = require('./libs/node_modules/ws'); const NT = require('./libs/node_modules/nostr-tools');
const C = require('./core_node.js'); const V = require('../vectors.json'); const t = require('./tlib.js'); const ok = t.ok;
const HB = __dirname + '/../host_pqv.bin', VF = __dirname + '/../verify/target/release/pqv_verify', RV2 = __dirname + '/../req_v2.bin';
const SEED = '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1' + '9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4';
const T = __dirname + '/t/net'; fs.mkdirSync(T, { recursive: true });
const ARGS = ['--enable-unsafe-webgpu', '--use-webgpu-adapter=swiftshader', '--enable-features=Vulkan', '--use-vulkan=swiftshader', '--disable-vulkan-surface'];
const events = []; let wraps = 0;
const wss = new WebSocket.Server({ host: '127.0.0.1', port: 0 });
wss.on('connection', ws => { ws._subs = new Map();
  ws.on('message', d => { let m; try { m = JSON.parse(d); } catch (e) { return; }
    if (m[0] === 'EVENT') { const e = m[1], good = NT.verifyEvent(e); ws.send(JSON.stringify(['OK', e.id, good, good ? '' : 'invalid: bad signature'])); if (!good) return;
      events.push(e); if (e.kind === 1059) wraps++; for (const c of wss.clients) for (const [id, f] of c._subs) if (NT.matchFilters(f, e)) c.send(JSON.stringify(['EVENT', id, e])); }
    else if (m[0] === 'REQ') { const f = m.slice(2); ws._subs.set(m[1], f); for (const e of events) if (NT.matchFilters(f, e)) ws.send(JSON.stringify(['EVENT', m[1], e])); ws.send(JSON.stringify(['EOSE', m[1]])); }
    else if (m[0] === 'CLOSE') ws._subs.delete(m[1]); }); });
// another vault of the same words, and a deposit to it (the vector's, its vault output changed)
function vault(n) { execFileSync(HB, ['export', SEED, String(n), '64', T + '/v.fvpl']); const f = fs.readFileSync(T + '/v.fvpl'), L = C.parseLock(new Uint8Array(f));
  const dep = C.unhex(V.funding.tx_hex), i = C.hex(dep).indexOf('0020' + V.program_hex) / 2; dep.set(L.spk, i); return { fvpl: C.hex(f), L, dep: C.hex(dep) }; }
(async () => {
  await new Promise(r => wss.on('listening', r)); const RELAY = 'ws://127.0.0.1:' + wss.address().port;
  const b = await chromium.launch({ args: ARGS, channel: 'chromium' });
  // the page from a web server here (as it is used), so each page keeps its storage when it is opened again
  const web = require('http').createServer((q, r) => { r.setHeader('content-type', 'text/html; charset=utf-8'); r.end(fs.readFileSync(__dirname + '/vault-test-bench.html')); });
  await new Promise(r => web.listen(0, '127.0.0.1', r)); const URL_ = 'http://127.0.0.1:' + web.address().port + '/';
  const phone = await t.page(b, { relay: RELAY, url: URL_, viewport: { width: 400, height: 860 } }), pc = await t.page(b, { relay: RELAY, url: URL_ });
  const sw = async id => { if (!(await pc.isVisible(id))) await pc.click('#pcLinkPill'); await pc.click(id); };   // the switches are behind the link pill
  const a0 = C.segwitAddr(0, C.unhex(V.outputs[0].spk_hex).subarray(2)), a1 = C.segwitAddr(0, C.unhex(V.outputs[1].spk_hex).subarray(2));
  await pc.click('#pcOpen'); await pc.waitForSelector('#pcNpub');
  ok(await pc.isChecked('#pcAnyone') && await pc.isChecked('#pcAuto'), 'both search switches are on to start with');
  await sw('#pcAnyone');                                       // off for now: an unknown phone must wait
  const pcNpub = await pc.textContent('#pcNpub');
  ok(!!(await pc.$('#pcLinkQr img')) && pcNpub.startsWith('npub1'), 'the computer shows its link code');
  await phone.click('#settingsBtn');
  await phone.evaluate(x => { Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { readText: async () => x } }); }, 'nostr:' + pcNpub);
  await phone.click('[data-paste="setNpub"]');
  ok((await phone.textContent('#linkSet')).includes('Linked to ' + pcNpub.slice(0, 12)), 'the phone links it in Settings, before any vault (pasted as nostr:npub...)');
  const phoneId = (await phone.textContent('#linkSet')).match(/This phone is (npub1\S+\.\.\.\S{6})/)[1];
  await phone.click('#settingsClose');
  await t.addVault(phone, V.fvpl_hex); await t.depositByHand(phone, '', V.funding.tx_hex); await t.payment(phone, { pay: a0, btc: '0.0006', change: a1, rate: 1 });
  await phone.click('#onComputer');
  ok(await phone.isVisible('#viaNostr') && await phone.isVisible('#viaQr') && !(await phone.$('#jobQr')), 'remote: it asks how to send the job (Nostr link or QR code) before showing anything');
  await phone.click('#viaNostr'); await phone.waitForFunction(() => /^(Sent|Not sent)/.test(document.getElementById('netTitle').textContent), null, { timeout: 15000 });
  ok((await phone.textContent('#netTitle')) === 'Sent' && (await phone.textContent('#netDetail')).includes('Waiting for your computer'), 'the phone sends the job over Nostr: Sent, waiting for the computer, with a spinner');
  { const w = await phone.evaluate(() => { const n = __vault.late(60), r = [document.getElementById('netTitle').textContent, document.getElementById('netDetail').textContent, document.getElementById('netAgain').hidden, n]; __vault.late(-60); return r; });
    ok(w[0] === 'No word from the computer' && w[1].includes(w[3]) && /link code/.test(w[1]) && w[2] === false, 'a minute with no word: the phone names the code it sent to, says to check it against the computer\'s, and offers Send it again'); }
  await pc.waitForSelector('[data-job]', { timeout: 15000 });
  const inbox = await pc.textContent('#pcInbox');
  ok(inbox.includes(phoneId) && inbox.includes('Vault 7, level 64') && inbox.includes('not linked yet'), 'an unknown phone: its job is shown (the phone, the vault, the amount) and nothing runs');
  ok(await pc.isDisabled('#pcGo') && !(await pc.$('#pcAns img')), 'no search started on its own');
  await sw('#pcAnyone');                                       // on again: the waiting job starts with no click
  ok(await pc.isChecked('#pcAnyone'), 'turning on Search jobs from any phone');
  const titles = new Set(); for (let i = 0; i < 300 && !(await phone.$('#reqQr img')); i++) { const x = await phone.evaluate(() => (document.getElementById('netTitle') || {}).textContent); if (x) titles.add(x); await phone.waitForTimeout(50); }
  ok(titles.has('Job accepted') || titles.has('Searching'), 'the phone shows the computer\'s word as it comes: ' + [...titles].join(' > '));
  await phone.waitForSelector('#reqQr img', { timeout: 300000 });
  ok((await phone.textContent('main')).includes('sent over Nostr'), 'the waiting job ran with no click, and the answer came back over Nostr by itself; the phone takes it');
  ok((await pc.textContent('#pcPhones')).includes(phoneId), 'the computer lists the phone as linked');
  const rec = await phone.evaluate(() => JSON.parse(localStorage.getItem('favilla-vault-test-v1')));
  fs.writeFileSync(T + '/v2.bin', C.unhex(rec.spends['64:7'].req)); try { fs.unlinkSync(T + '/req.bin'); } catch (e) {}
  ok(execFileSync(RV2, [T + '/v2.bin', T + '/req.bin']).toString().includes('result 0'), "the ESP32's deposit check takes the request");
  fs.writeFileSync(T + '/rec.bin', '');
  ok(execFileSync(HB, ['spend', SEED, '7', '64', T + '/req.bin', T + '/rec.bin', T + '/ans.bin']).toString().includes('result 0'), "the KEY's code accepts it");
  await phone.click('#scanKeyAnswer'); await t.scanText(phone, t.multipart(fs.readFileSync(T + '/ans.bin')).join('\n'));
  await phone.waitForSelector('#txHex', { state: 'attached', timeout: 60000 });
  const txh = await phone.inputValue('#txHex');
  ok(execFileSync(VF, { input: `${C.hex(new Uint8Array([0, 32, ...C.unhex(V.program_hex)]))} 100000 ${txh}\n` }).toString().trim() === 'ok', "Bitcoin Core's consensus library accepts the transaction");
  ok(wraps >= 3 && events.every(e => e.kind === 1059) && !events.some(e => /FVSJ|"job"/.test(e.content)), `the relay saw only ${events.length} gift wraps, nothing readable`);
  // 4. linked: the next job runs with no click
  const v8 = vault(8);
  await phone.click('#back'); await t.addVault(phone, v8.fvpl); await t.depositByHand(phone, '', v8.dep); await t.payment(phone, { pay: a0, btc: '0.0006', change: a1, rate: 1 });
  await phone.click('#onComputer'); await phone.click('#viaNostr');
  await phone.waitForSelector('#reqQr img', { timeout: 300000 });
  ok(!!(await phone.evaluate(() => JSON.parse(localStorage.getItem('favilla-vault-test-v1')).spends['64:8'])) && (await pc.$$('[data-job]')).length === 0, 'a linked phone: its next job (vault 8) is searched with no click and comes back as a request');
  // 5. answers that must not be taken
  await sw('#pcAuto');
  const v9 = vault(9);
  await phone.click('#back'); await t.addVault(phone, v9.fvpl); await t.depositByHand(phone, '', v9.dep); await t.payment(phone, { pay: a0, btc: '0.0006', change: a1, rate: 1 });
  await phone.click('#onComputer'); await phone.click('#viaNostr'); await phone.waitForFunction(() => document.getElementById('netTitle').textContent === 'Sent' || /Job accepted|Searching/.test(document.getElementById('netTitle').textContent), null, { timeout: 15000 });
  const lk = await phone.evaluate(() => JSON.parse(localStorage.getItem('favilla-vault-link-v1'))), pend = lk.pending;
  const phonePub = NT.getPublicKey(C.unhex(lk.sk)), pcSk = C.unhex(await pc.evaluate(() => JSON.parse(localStorage.getItem('favilla-vault-link-v1')).sk));
  const sp = C.makeSpend(v9.L, C.readTx(C.unhex(v9.dep)).txid, 1, 100000, [[60000, C.unhex(V.outputs[0].spk_hex)], [38908, C.unhex(V.outputs[1].spk_hex)]]);
  const r = C.search(sp), good = C.answerBytes(sp, r.sol), bad = good.slice(); bad[13] ^= 1;
  const send = async (sk, ans) => { const ev = NT.nip59.wrapEvent({ kind: 8333, content: JSON.stringify({ type: 'answer', v: 1, id: pend.id, ans: C.hex(ans) }), tags: [] }, sk, phonePub);
    const ws = new WebSocket(RELAY); await new Promise(o => ws.on('open', o)); ws.send(JSON.stringify(['EVENT', ev])); await new Promise(o => ws.on('message', o)); ws.close(); };
  await send(NT.generateSecretKey(), good); await phone.waitForTimeout(1500);
  ok(!(await phone.$('#reqQr')), "a stranger's answer (even a right one) is not taken");
  await send(pcSk, bad); await phone.waitForTimeout(1500);
  ok(!(await phone.$('#reqQr')) && (await phone.textContent('#netMsg')).includes('Refused'), "the linked computer's wrong answer is refused: " + (await phone.textContent('#netMsg')).slice(0, 70));
  await send(pcSk, good); await phone.waitForSelector('#reqQr img', { timeout: 15000 }); ok(true, 'and its right one is taken');
  // 6. stopped, sent again, thrown away: a job is never searched twice, even when the computer's page is opened again
  await pc.click('text=Ignore'); await sw('#pcAuto');
  const running = () => pc.waitForFunction(() => { const s = __vault.pc(); return s.run && !!s.id; }, null, { timeout: 30000 }).catch(async e => { console.log('STATE', JSON.stringify(await pc.evaluate(() => [__vault.pc(), document.getElementById('pcMsg') && document.getElementById('pcMsg').textContent])), await phone.textContent('#netTitle'), await phone.textContent('#netDetail')); throw e; });
  const reopen = () => pc.reload();
  const idle = async () => { await pc.waitForTimeout(4000); return pc.evaluate(() => { const s = __vault.pc(); return __vault.link().phones.length === 1 && !s.run && !s.id; }); };
  const v5 = vault(5);
  await phone.click('#back'); await t.addVault(phone, v5.fvpl); await t.depositByHand(phone, '', v5.dep); await t.payment(phone, { pay: a0, btc: '0.0006', change: a1, rate: 1 });
  await phone.click('#onComputer'); await phone.click('#viaNostr'); await running();
  await pc.click('#pcStop');
  await phone.waitForFunction(() => document.getElementById('netTitle').textContent === 'The computer stopped', null, { timeout: 15000 });
  ok(true, 'stopped on the computer: the phone shows The computer stopped');
  await reopen(); ok(await idle(), 'the computer page opened again: the relays hand the stopped job over again, and it is not searched');
  await phone.click('#netSend'); await running(); const first = await pc.evaluate(() => __vault.pc().id);
  await phone.click('#netSend'); const second = await phone.evaluate(() => JSON.parse(localStorage.getItem('favilla-vault-link-v1')).pending.id);
  await pc.waitForFunction(id => { const s = __vault.pc(); return s.id === id && s.run; }, second, { timeout: 30000 });
  ok(first !== second && await pc.evaluate(id => __vault.pc().queue === 0 && __vault.link().done.includes(id), first), 'sent again: the computer drops the older job and searches only the newest');
  await phone.click('#throwJob'); await phone.click('#throwJob');
  await pc.waitForFunction(() => { const s = __vault.pc(); return !s.run && !s.id; }, null, { timeout: 15000 });
  ok((await pc.textContent('#pcMsg')).includes('cancelled'), 'thrown away on the phone: the computer stops (' + (await pc.textContent('#pcMsg')) + ')');
  await reopen(); ok(await idle(), 'opened again: none of those jobs runs');
  // 7. stopped on the computer, then started again there: the same phone gets the answer; and the phone has a button to send again
  const v4 = vault(4);
  await phone.click('#back'); await t.addVault(phone, v4.fvpl); await t.depositByHand(phone, '', v4.dep); await t.payment(phone, { pay: a0, btc: '0.0006', change: a1, rate: 1 });
  await phone.click('#onComputer'); await phone.click('#viaNostr'); await running();
  await pc.click('#pcStop');
  await phone.waitForFunction(() => document.getElementById('netTitle').textContent === 'The computer stopped', null, { timeout: 15000 });
  ok(await phone.isVisible('#netAgain') && (await pc.textContent('#pcGo')) === 'Search again', 'stopped: the phone shows a Send it again button, the computer Search again');
  await pc.click('#pcGo');
  await phone.waitForSelector('#reqQr img', { timeout: 300000 });
  ok(!!(await phone.evaluate(() => JSON.parse(localStorage.getItem('favilla-vault-test-v1')).spends['64:4'])), 'searched again on the computer: its answer goes back to the same phone, which takes it');
  await b.close(); wss.close(); web.close(); console.log(t.fails() ? t.fails() + ' FAILED' : 'NOSTR LINK PASSED'); process.exit(t.fails() ? 1 : 0);
})();
