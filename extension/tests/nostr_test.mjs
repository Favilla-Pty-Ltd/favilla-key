// nostr_test.mjs - Nostr for websites over USB (issue #185): the shipped extension in a real Chrome, and the KEY's own
// channel code (harness/usb_nostr/key.cpp: chan_key.h and usb_nostr.inc) behind it. Pretended: the cable (WebHID) and
// the signer. NODE_PATH=$(npm root -g) node extension/tests/nostr_test.mjs [folder for screenshots]
import { createRequire } from 'node:module';
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path'; import os from 'node:os'; import vm from 'node:vm';
import { spawn, execFileSync } from 'node:child_process'; import { fileURLToPath } from 'node:url';
const { chromium } = createRequire(import.meta.url)('playwright');
const here = path.dirname(fileURLToPath(import.meta.url)), root = path.join(here, '../..'), ext = path.join(here, '../favilla-login'), shots = process.argv[2], tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fn-'));
let bad = 0; const ok = (c, t) => { console.log((c ? 'ok:   ' : 'FAIL: ') + t); if (!c) bad++; };
vm.runInThisContext(fs.readFileSync(path.join(ext, 'nostr.js'), 'utf8') + ';globalThis.N0=FavillaNostr'); const N = globalThis.N0;
execFileSync('g++', ['-std=c++17', '-O1', '-g', '-fsanitize=address,undefined', '-I' + path.join(root, 'src'), '-o', path.join(tmp, 'key'), path.join(root, 'harness/usb_nostr/key.cpp'), '-lcrypto'], { stdio: 'inherit' });

// the pretend signer
const owner = N.generateSecretKey(), ownerPub = N.getPublicKey(owner), bunker = N.generateSecretKey(), bunkerPub = N.getPublicKey(bunker), hex = s => Buffer.from(s).toString('hex');
const K = { ask: null, auto: 1, apps: {}, mode: 'sign', seen: [], events: [], gone: false };
const p = spawn(path.join(tmp, 'key'), [], { stdio: ['pipe', 'pipe', 'ignore'] }); let buf = '', wait = [], lines = [];
p.stdout.on('data', d => { buf += d; for (let i; (i = buf.indexOf('\n')) >= 0;) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (l === '.') { wait.shift()(lines); lines = []; } else lines.push(l); } }); p.on('exit', c => { if (!K.gone) { console.log('FAIL: the KEY\'s code stopped (' + c + ')'); process.exit(1); } });
let chain = Promise.resolve(); const key = l => chain = chain.then(() => new Promise(r => { wait.push(r); p.stdin.write(l + '\n'); }));
await key('W ' + ownerPub); await key('B ' + bunkerPub);
async function signer(ev) {
  K.events.push(ev); const conv = N.nip44.v2.utils.getConversationKey(bunker, ev.pubkey), q = JSON.parse(N.nip44.v2.decrypt(ev.content, conv)); K.seen.push(q);
  if (!N.verifyEvent(ev) || ev.tags[0][1] !== bunkerPub) { console.log('FAIL: a bad event reached the KEY'); bad++; }
  if (!K.apps[ev.pubkey]) { await key('D ' + ev.id.slice(0, 16) + '02'); return; }
  let result = null, error = null;
  if (q.method === 'sign_event') { const t = JSON.parse(q.params[0]); if (K.mode === 'reject') error = 'user rejected'; else { if (K.mode === 'wait') await new Promise(r => K.press = r); if (K.mode === 'tamper') t.content += '!'; result = JSON.stringify(N.finalizeEvent(t, K.mode === 'forge' ? bunker : owner)); if (K.mode === 'badsig') { const e = JSON.parse(result); e.sig = e.sig.replace(/^../, e.sig.startsWith('00') ? '01' : '00'); result = JSON.stringify(e); } } }
  else if (!K.dms) error = 'messages are turned off for this app on the KEY';
  else { const c = N.nip44.v2.utils.getConversationKey(owner, q.params[0]); result = q.method === 'nip44_encrypt' ? N.nip44.v2.encrypt(q.params[1], c) : N.nip44.v2.decrypt(q.params[1], c); }
  const r = N.finalizeEvent({ kind: 24133, created_at: Math.floor(Date.now() / 1000), tags: [['p', ev.pubkey]], content: N.nip44.v2.encrypt(JSON.stringify({ id: q.id, result, error }), conv) }, bunker);
  await key('O ' + hex('["EVENT",' + JSON.stringify(r) + ']'));
}
const srv = http.createServer((q, r) => {
  if (q.method === 'POST') { let b = ''; q.on('data', d => b += d).on('end', async () => { const ls = await key('M ' + b); r.setHeader('access-control-allow-origin', '*'); r.end(JSON.stringify(ls.filter(l => l[0] === 'R').map(l => l.slice(2))));
    for (const l of ls) { if (l[0] === 'E') signer(JSON.parse(Buffer.from(l.slice(2), 'hex'))); if (l[0] === 'V') { delete K.apps[l.slice(2)]; K.revoked = l.slice(2); }
      if (l[0] === 'N') { const [, nm, client, sec] = l.split(' '); K.ask = { name: Buffer.from(nm, 'hex').toString(), sec }; if (K.auto !== null) { if (K.auto === 1) K.apps[client] = 1; await key('A ' + K.auto); } else K.client = client; } } }); return; }
  r.setHeader('content-type', 'text/html'); try { r.end(fs.readFileSync(path.join(here, '../test-pages', path.basename(q.url)))); } catch { r.end('no'); }
}).listen(0), port = srv.address().port, base = `http://localhost:${port}`;

const ctx = await chromium.launchPersistentContext(path.join(tmp, 'p'), { channel: 'chromium', headless: true, args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, '--no-sandbox'], deviceScaleFactor: 2 });
const sw = ctx.serviceWorkers()[0] || await ctx.waitForEvent('serviceworker'), id = sw.url().split('/')[2];
{ const q = await ctx.newPage(); await q.goto(base + '/nostr.html'); ok(await q.evaluate(() => typeof window.nostr === 'undefined'), 'not paired: no window.nostr at all'); await q.close(); }
// the cable: a message is built and checked by the shipped chan.js, and answered by the KEY's own code
await sw.evaluate(async base => {
  const F = self.FavillaChan, D = self.FavillaDev, id = new Uint8Array(8).fill(0x11), k = new Uint8Array(32).fill(0x22); let ctr = 0; self.__pops = []; self.__here = true; self.__life = 'ok';
  D.hasHid = () => true; D.find = async () => self.__here ? {} : null; D.getPair = async () => ({ id, k, ctr, keyId: '11' });
  D.request = async (cmd, body) => { if (self.__life === 'deaf') throw new Error('The KEY did not answer.'); const m = await F.buildReq(cmd, id, ++ctr, body, k); if (m.length > 512) throw new Error('too long'); const ra = new F.Reasm(); let w; for (const r of F.frag(m)) w = ra.feed(r); const r = await (await fetch(base + '/m', { method: 'POST', body: F.hex(w) })).json(); if (r.length !== 1) throw new Error('answers: ' + r.length);
    const a = F.unhex(r[0]); const o = await F.openRsp(a, k); if (!o) throw new Error('The answer did not check out.'); return { type: o.type, status: o.body[0], body: o.body, ctr: o.ctr }; };
  chrome.action.openPopup = async o => { self.__pops.push((await chrome.storage.session.get('nostrNow')).nostrNow); };
  Object.assign(self.FavillaNip07.T, { poll: 15, press: 250 });
  await chrome.storage.local.set({ pair: { id: '1111111111111111', k: '22'.repeat(32), ctr: 0 } }); await self.FavillaNip07.sync();
}, base);
const tab = await ctx.newPage(); await tab.goto(base + '/nostr.html'); await tab.bringToFront();
const call = (f, a) => tab.evaluate(([f, a]) => { const n = window.nostr, g = f.split('.').reduce((o, k) => o[k], n); return g(...a).then(v => ({ v }), e => ({ e: e.message })); }, [f, a]);
const pops = () => sw.evaluate(() => { const p = self.__pops; self.__pops = []; return p; }), now = () => sw.evaluate(async () => (await chrome.storage.session.get('nostrNow')).nostrNow || null), sites = () => sw.evaluate(async () => (await chrome.storage.local.get('nsites')).nsites || {});
const host = 'localhost:' + port, note = { kind: 1, content: 'Good morning from South Fremantle.', tags: [['t', 'gm']], created_at: 1798000000 };

ok(await tab.evaluate(() => window.early), 'paired: window.nostr is there before the page\'s own script runs');
K.auto = 0; let r = await call('getPublicKey', []); ok(/Declined on your KEY/.test(r.e) && K.ask.name === host, 'the KEY is asked by the site\'s name, and a no is a no'); ok((await pops())[0].state === 'connect' && !await now(), 'the pop-up said to look at the KEY, and is put away');
r = await call('getPublicKey', []); ok(/Not now/.test(r.e) && !(await pops()).length, 'the page cannot ask again at once');
await sw.evaluate(() => new Promise(r => { const t = Date.now; Date.now = () => t() + 21000; r(); })); K.auto = 1;
r = await call('getPublicKey', []); ok(r.v === ownerPub, 'ENTER: the site gets the owner\'s public key'); ok(Object.keys(await sites()).join() === host, 'and is remembered'); await pops();
r = await call('getPublicKey', []); ok(r.v === ownerPub && !(await pops()).length, 'the next time nothing is asked');
r = await call('signEvent', [note]); ok(r.v && r.v.pubkey === ownerPub && r.v.content === note.content && JSON.stringify(r.v.tags) === '[["t","gm"]]' && N.verifyEvent({ ...r.v }), 'a note is signed, and the signature is right'); ok(!(await pops()).length, 'Auto: nothing opens');
r = await call('signEvent', [{ kind: 1, content: 'x'.repeat(12000), tags: [], created_at: 1798000001 }]); ok(r.v && r.v.content.length === 12000 && N.verifyEvent({ ...r.v }), 'a long note goes in parts, both ways'); await pops();
r = await call('signEvent', [{ kind: 1, content: 'x'.repeat(40000), tags: [], created_at: 1798000001 }]); ok(/too long/.test(r.e), 'one the KEY cannot take is refused with the reason'); await pops();
{ const many = await tab.evaluate(async n => Promise.all([1, 2, 3, 4, 5].map(i => window.nostr.signEvent({ ...n, content: 'n' + i }).then(e => e.content))), note); ok(many.join() === 'n1,n2,n3,n4,n5', 'five at once: one after the other, each its own'); await pops(); }
// a site signing in to its relays: the owner's note is not kept waiting behind them
{ const at = K.seen.length; K.mode = 'wait'; const all = tab.evaluate(async n => { const auth = (r, c) => window.nostr.signEvent({ kind: 22242, content: '', created_at: 1798000002, tags: [['relay', 'wss://r' + r + '/'], ['challenge', c]] }).then(e => 'signed ' + e.tags[1][1], e => e.message);
    const a = []; for (let i = 0; i < 14; i++) a.push(auth(i, 'c' + i)); a.push(auth(3, 'again')); return { mine: (await window.nostr.signEvent(n)).content, a: await Promise.all(a) }; }, note);
  await tab.waitForTimeout(300); K.mode = 'sign'; K.press(); const o = await all, order = K.seen.slice(at).map(q => JSON.parse(q.params[0]).kind);
  ok(o.mine === note.content && order[1] === 1, 'a note goes ahead of the relay sign-ins that were waiting'); const n = o.a.filter(x => /^signed/.test(x)).length;
  ok(n === 11 && order.length === 12 && o.a.slice(11, 14).every(x => /too many relay/.test(x)), 'ten relay sign-ins wait, the rest are refused at once'); ok(/too many/.test(o.a[3]) && o.a[14] === 'signed again', 'the newest one for a relay takes the old one\'s place'); await pops();
  K.mode = 'wait'; const old = tab.evaluate(() => Promise.all([1, 2].map(i => window.nostr.signEvent({ kind: 22242, content: '', tags: [['relay', 'wss://s' + i], ['challenge', 'x']] }).then(() => 1, () => 0)))); await sw.evaluate(() => { self.FavillaNip07.T.auth = 100; }); await tab.waitForTimeout(400); K.mode = 'sign'; K.press();
  ok((await old).join() === '1,0', 'one that waited too long is refused, not signed'); await sw.evaluate(() => { self.FavillaNip07.T.auth = 30000; }); await pops(); }
// a site with a queue of its own (Coracle): it sends the next only when the last is answered, and a like is at the end of it
{ await sw.evaluate(() => { const t = Date.now; Date.now = () => t() + 61000; }); const at = K.seen.length; const run = () => tab.evaluate(async n => { const a = []; for (let i = 0; i < 20; i++) a.push(await window.nostr.signEvent({ kind: 22242, content: '', created_at: 1798000002, tags: [['relay', 'wss://q' + i + '/'], ['challenge', 'q']] }).then(() => 1, e => e.message)); return { a, mine: (await window.nostr.signEvent(n)).content }; }, note);
  let o = await run(); ok(o.a.filter(x => x === 1).length === 6 && o.a.slice(6).every(x => /too many relay/.test(x)) && o.mine === note.content && K.seen.length - at === 7, 'one at a time: six relay sign-ins, the rest refused at once, and the like is signed'); ok(!(await pops()).length, 'and no pop-up opens for the refused ones');
  await sw.evaluate(() => { const t = Date.now; Date.now = () => t() + 61000; }); o = await run(); ok(o.a.filter(x => x === 1).length === 6, 'a minute later it gets six more'); await pops(); }
K.mode = 'wait'; { const w = call('signEvent', [note]); await tab.waitForTimeout(700); const n = await now(); ok(n && n.state === 'press' && n.what === 'wants to post a note' && n.text === note.content && (await pops()).length === 1, 'Manual: after a moment the pop-up says what is asked');
  const u = await ctx.newPage(); await u.setViewportSize({ width: 340, height: 500 }); await u.goto(`chrome-extension://${id}/popup.html`); await u.waitForTimeout(400); ok(await u.isVisible('#nwait') && !await u.isVisible('#home') && await u.textContent('#nhost') === host && await u.textContent('#ntext') === note.content, 'the pop-up shows the site and the note, and nothing else'); if (shots) await u.screenshot({ path: path.join(shots, 'n1-press.png') });
  K.press(); r = await w; ok(r.v && r.v.content === note.content, 'ENTER on the KEY signs it'); await tab.waitForTimeout(300); ok(u.isClosed(), 'and the pop-up closes by itself'); }
{ const w = call('signEvent', [note]); await tab.waitForTimeout(500); const u = await ctx.newPage(); await u.goto(`chrome-extension://${id}/popup.html`); await u.waitForTimeout(300); await u.click('#nstop').catch(() => {}); r = await w; ok(/Stopped/.test(r.e), 'Stop lets go of it'); if (!u.isClosed()) await u.close(); K.press(); await tab.waitForTimeout(150); await pops(); await tab.bringToFront(); }
K.mode = 'sign'; r = await call('signEvent', [note]); ok(r.v && r.v.content === note.content, 'a late answer to the stopped one is not mistaken for the next');
for (const [m, t] of [['tamper', 'a changed note'], ['forge', 'another key\'s signature'], ['badsig', 'a wrong signature']]) { K.mode = m; r = await call('signEvent', [note]); ok(/did not check out/.test(r.e), t + ' is never given to the site'); }
K.mode = 'reject'; r = await call('signEvent', [note]); ok(/Declined on your KEY/.test(r.e), 'BACK on the KEY'); K.mode = 'sign'; await pops();
for (const e of [null, {}, { kind: -1, content: '' }, { kind: 1 }, { kind: 1, content: '', tags: [[1]] }, { kind: 1, content: '', tags: 'x' }]) { r = await call('signEvent', [e]); if (!/not a Nostr event/.test(r.e)) ok(false, 'a bad event: ' + JSON.stringify(e)); } ok(true, 'what is not an event never reaches the KEY');
const friend = N.getPublicKey(N.generateSecretKey()); await sw.evaluate(() => { const t = Date.now; Date.now = () => t() + 30000; });
r = await call('nip44.encrypt', [friend, 'hi']); ok(/messages are off for this site/.test(r.e) && /NOSTR, Apps/.test(r.e), 'messages are off for a website until the owner turns them on on the KEY'); ok((await now()).state === 'say', 'and the pop-up says how');
await pops(); await sw.evaluate(() => { const t = Date.now; Date.now = () => t() + 30000; }); r = await call('nip44.decrypt', [friend, 'x']); ok(/messages are off/.test(r.e) && !(await pops()).length, 'the site tries again: the pop-up does not open by itself a second time'); ok(Object.values(await sites())[0].off, 'it is remembered for the pop-up\'s own line');
{ const u = await ctx.newPage(); await u.setViewportSize({ width: 340, height: 400 }); await u.goto(`chrome-extension://${id}/popup.html`); await u.waitForTimeout(400); ok(await u.isVisible('#nerr') && await u.textContent('#nstop') === 'Close' && !await u.isVisible('#nwait'), 'in words'); if (shots) await u.screenshot({ path: path.join(shots, 'n2-messages.png') }); await u.click('#nstop').catch(() => {}); if (!u.isClosed()) await u.close(); await tab.bringToFront(); }
{ const at = K.seen.length; r = await tab.evaluate(async f => Promise.all(Array.from({ length: 50 }, () => window.nostr.nip44.decrypt(f, 'x').then(() => '', e => e.message))), friend); ok(r.every(x => /messages are off/.test(x)) && K.seen.length === at, 'a site that asks fifty times over: the KEY is not asked again for a while'); }
await sw.evaluate(() => { const t = Date.now; Date.now = () => t() + 16000; });
K.dms = true; r = await call('nip44.encrypt', [friend, 'hi']); { const c = r.v; r = await call('nip44.decrypt', [friend, c]); ok(r.v === 'hi' && !Object.values(await sites())[0].off, 'turned on: encrypt and decrypt, and the line goes'); } { const at = K.seen.length, c = (await call('nip44.encrypt', [friend, 'yo'])).v; const o = await tab.evaluate(async ([f, c, n]) => { const m = Array.from({ length: 40 }, () => window.nostr.nip44.decrypt(f, c)); const mine = window.nostr.signEvent(n); return { mine: (await mine).content, m: await Promise.all(m) }; }, [friend, c, note]);
  ok(o.mine === note.content && o.m.every(x => x === 'yo') && K.seen.slice(at).findIndex(q => q.method === 'sign_event') <= 2, 'forty messages being read: a note goes ahead of them and is not refused'); }
r = await call('nip44.encrypt', ['zz', 'hi']); ok(/not a message/.test(r.e), 'a wrong key is refused');
K.apps = {}; r = await call('signEvent', [note]); ok(r.v && Object.keys(K.apps).length === 1, 'removed on the KEY: the site is asked for again, then signs'); await pops();
for (const [s, t, w] of [['011', /not in NOSTR mode/, 'another mode'], ['101', /NOSTR PIN/, 'locked']]) { await key('S ' + s.slice(0, 2) + '0'); await sw.evaluate(() => { const d = Date.now; Date.now = () => d() + 30000; }); r = await call('signEvent', [note]); ok(t.test(r.e), w + ': ' + r.e); } await key('S 110');
await sw.evaluate(() => { self.__life = 'deaf'; }); r = await call('signEvent', [note]); ok(/did not answer/.test(r.e) && /Change mode, Bluetooth/.test(r.e), 'a KEY on Wi-Fi does not hear the cable: says where to switch'); await sw.evaluate(() => { self.__life = 'ok'; self.__here = false; }); r = await call('signEvent', [note]); ok(/Plug your KEY/.test(r.e), 'unplugged'); await sw.evaluate(() => { self.__here = true; });
{ await sw.evaluate(async () => { await chrome.storage.session.remove('nostrNow'); const v = await chrome.storage.local.get('nsites'); for (const k in v.nsites) v.nsites[k].off = true; await chrome.storage.local.set(v); }); const u = await ctx.newPage(); await u.addInitScript(([base]) => { const q = chrome.tabs.query.bind(chrome.tabs); chrome.tabs.query = async o => o && o.active ? [(await q({})).find(t => t.url && t.url.startsWith(base))] : q(o); }, [base]); await u.setViewportSize({ width: 340, height: 700 }); await u.goto(`chrome-extension://${id}/popup.html`); await u.waitForTimeout(500);
  ok(await u.isVisible('#nostr') && /^npub1\w{6}…\w{6}$/.test(await u.textContent('#npub')), 'the pop-up on that site shows who it is signed in as'); ok(/Private messages are off for this site/.test(await u.textContent('#nmsg')) && await u.isVisible('#nmsg'), 'and that its messages are off'); ok(await u.evaluate(() => window.__favillaNpub('7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e')) === 'npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg', 'npub: NIP-19\'s own example'); if (shots) await u.screenshot({ path: path.join(shots, 'n3-site.png') });
  await u.click('#nforget'); await u.waitForTimeout(500); ok(/here and on your KEY/.test(await u.textContent('#nstat')) && K.revoked && !Object.keys(await sites()).length, 'Disconnect: gone here and on the KEY'); await u.close(); }
{ const u = await ctx.newPage(); await sw.evaluate(() => chrome.storage.local.set({ nsites: { 'coracle.social': { sk: '01'.repeat(32), key: 'x', owner: '02'.repeat(32) }, 'snort.social': { sk: '03'.repeat(32), key: 'x', owner: '02'.repeat(32) } } })); await u.setViewportSize({ width: 700, height: 1000 }); await u.goto(`chrome-extension://${id}/probe.html`); await u.waitForTimeout(400); ok(await u.isChecked('#nostron') && await u.textContent('#ncount') === '2 sites', 'Settings: on, and the websites'); await u.click('#nwrap>summary'); if (shots) await u.screenshot({ path: path.join(shots, 'n4-settings.png'), fullPage: true });
  await u.uncheck('#nostron'); await u.waitForTimeout(400); await u.close(); await tab.reload(); ok(await tab.evaluate(() => typeof window.nostr === 'undefined'), 'turned off: window.nostr is gone from pages'); }
{ await sw.evaluate(async () => { await chrome.storage.local.set({ nostr: true }); await self.FavillaNip07.sync(); }); const q = await ctx.newPage(); await q.addInitScript(() => { window.nostr = { mine: 1 }; }); await q.goto(base + '/nostr.html'); ok(await q.evaluate(() => window.nostr.mine === 1 || Object.isFrozen(window.nostr)), 'one signer or the other, never half of each');
  ok((await sw.evaluate(() => self.FavillaNip07.label('accounts.a-very-long-name.example.com'))).endsWith('.example.com'), 'a long name keeps its end'); ok((await sw.evaluate(() => self.FavillaNip07.label('accounts.a-very-long-name.example.com'))).length === 23, 'in the KEY\'s 23 characters');
  ok(await sw.evaluate(() => ['http://a.com/', 'file:///x', 'chrome://x', 'data:,x'].every(u => self.FavillaNip07.hostOf(u) === '')), 'only secure pages'); }
{ await sw.evaluate(() => chrome.storage.local.set({ pair: null })); await tab.waitForTimeout(400); ok(!Object.keys(await sites()).length, 'unpaired: the websites are forgotten here'); await tab.reload(); ok(await tab.evaluate(() => typeof window.nostr === 'undefined'), 'and window.nostr is gone'); }
K.gone = true; await ctx.close(); p.kill(); srv.close(); srv.closeAllConnections?.(); fs.rmSync(tmp, { recursive: true, force: true });
console.log(bad ? `\n${bad} FAILED` : '\nall passed'); process.exit(bad ? 1 : 0);
