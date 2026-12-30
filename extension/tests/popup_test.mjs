// popup_test.mjs - the phone link in a real Chromium with the extension loaded (issue #136).
// The relay and the phone are stand-ins in this file; everything else is the shipped code.
//   NODE_PATH=$(npm root -g) node extension/tests/popup_test.mjs [folder for screenshots]
import { createRequire } from 'node:module';
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path'; import os from 'node:os'; import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
const require = createRequire(import.meta.url), { chromium } = require('playwright');
const here = path.dirname(fileURLToPath(import.meta.url)), ext = path.join(here, '../favilla-login'), shots = process.argv[2];
const box = { TextEncoder, TextDecoder, crypto: globalThis.crypto, btoa, atob, Uint8Array, console }; box.self = box; box.globalThis = box; vm.createContext(box);
for (const f of ['nostr.js', 'link.js']) vm.runInContext(fs.readFileSync(path.join(ext, f), 'utf8'), box);
const L = box.FavillaLink, N = box.FavillaNostr, now = () => Math.floor(Date.now() / 1000);
let bad = 0; const ok = (c, t) => { console.log((c ? 'ok:   ' : 'FAIL: ') + t); if (!c) bad++; };

const extra = {
  '/first.html': '<title>Sign in</title><h1>Sign in</h1><form><label>Email<input type="email" autocomplete="username"></label><button>Next</button></form>',
  '/short.html': '<title>Sign up</title><h1>Create account</h1><form><input type="email" autocomplete="username"><input type="password" autocomplete="new-password" maxlength="8"></form>',
  '/one.html': '<title>Join</title><h1>Join</h1><form><input name="email" type="email"><input name="password" type="password"></form>',
  '/none.html': '<title>News</title><p>Nothing here</p>'
};
const srv = http.createServer((q, r) => { const p = q.url.split('?')[0]; r.setHeader('content-type', 'text/html'); if (extra[p]) return r.end(extra[p]); try { r.end(fs.readFileSync(path.join(here, '../test-pages', path.basename(p)))); } catch { r.statusCode = 404; r.end('no'); } }).listen(0);
const port = srv.address().port, at = (p, h = 'localhost') => `http://${h}:${port}/${p}`;
const ctx = await chromium.launchPersistentContext(fs.mkdtempSync(path.join(os.tmpdir(), 'fv-')), { channel: 'chromium', headless: true, args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, '--no-sandbox'], viewport: { width: 1000, height: 800 } });
const sw = ctx.serviceWorkers()[0] || await ctx.waitForEvent('serviceworker'), id = sw.url().split('/')[2];

// this file holds the route for a phone with an older app (one scan, one answer); pages_test.mjs holds the default one
await sw.evaluate(() => chrome.storage.local.set({ linkNext: false }));

// the relays: whatever is sent to one goes to everyone subscribed there
let down = new Set(), subs = [], sent = [], filters = [];
await ctx.routeWebSocket(/^wss:/, ws => {
  const name = new URL(ws.url()).host; if (down.has(name)) { ws.close(); return; }
  ws.onMessage(m => { const j = JSON.parse(m); if (j[0] === 'REQ') { filters.push(j[2]); subs.push({ name, ws, f: j[2] }); ws.send(JSON.stringify(['EOSE', j[1]])); } else if (j[0] === 'EVENT') { sent.push({ name, ev: j[1] }); ws.send(JSON.stringify(['OK', j[1].id, true, ''])); } });
});
const relay = ev => subs.forEach(s => { if (s.f['#p'][0] === ev.tags[0][1]) { try { s.ws.send(JSON.stringify(['EVENT', 'bl', ev])); } catch {} } });

const errs = [];
async function open(url) {
  const tab = await ctx.newPage(); await tab.goto(url); await tab.waitForTimeout(700);
  const tid = await sw.evaluate(async u => (await chrome.tabs.query({})).find(t => t.url === u).id, url);
  const pop = await ctx.newPage(); await pop.setViewportSize({ width: 340, height: 600 });
  pop.on('pageerror', e => errs.push(e.message)); pop.on('console', m => { if (m.type() === 'error' && !/WebSocket/.test(m.text())) errs.push(m.text()); });
  await pop.addInitScript(t => { const q = chrome.tabs.query.bind(chrome.tabs); chrome.tabs.query = async o => o && o.active ? [await chrome.tabs.get(t)] : q(o); const d = window.CanvasRenderingContext2D; void d; }, tid);
  await pop.goto(`chrome-extension://${id}/popup.html`); await pop.waitForTimeout(600);
  // the text inside the QR, read where it is drawn (the drawing itself is checked by eye and by a phone)
  await pop.evaluate(() => { const mk = window.qrcode; window.qrcode = function (a, b) { const q = mk(a, b), add = q.addData.bind(q); q.addData = (t, m) => { window.__qr = t; add(t, m); }; return q; }; for (const k in mk) window.qrcode[k] = mk[k]; });
  return { tab, pop };
}
const shot = async (p, n) => { if (shots) { const h = await p.evaluate(() => Math.ceil(document.body.getBoundingClientRect().height)); await p.setViewportSize({ width: 340, height: Math.min(600, Math.max(h, 100)) }); await p.screenshot({ path: path.join(shots, n + '.png') }); } };
const scan = async pop => { await pop.waitForSelector('#rqr:not([hidden])', { timeout: 9000 }); const f = L.readQr(await pop.evaluate(() => window.__qr), now()); const sk = N.generateSecretKey(); return { f, sk, say: b => relay(L.seal(sk, f.e, b, now())) }; };
const close = async o => { await o.pop.close(); await o.tab.close(); subs = []; };
const val = (t, s) => t.locator(s).inputValue();
const PW = 'Vk7#mTq2-xLw9!pRz4', OLD = 'old-Pass-1';

{ // a sign-up
  const o = await open(at('signup.html')); const { tab, pop } = o;
  ok(await pop.textContent('#pgo') === 'Make a new password' && await pop.isVisible('#user'), 'a sign-up page offers Make a new password, with the username box'); await shot(pop, '1-home');
  await pop.click('#pgo'); ok(/username or email/.test(await pop.textContent('#pnote')), 'a new login needs a username first');
  await pop.fill('#user', 'me@example.com'); await pop.click('#pgo');
  const ph = await scan(pop); await shot(pop, '2-qr');
  ok(ph.f.op === 1 && ph.f.site === 'localhost' && ph.f.user === 'me@example.com' && ph.f.relays.length === 3 && / on /.test(ph.f.name), 'the QR reads and says op 1, the site, the username, 3 relays, ' + ph.f.name);
  ok(filters.every(f => f.kinds[0] === 28333 && f['#p'].length === 1), 'the relay is asked only for this session');
  ph.say({ t: 'hello', v: 1, n: 'iPhone' }); await pop.waitForSelector('#rcode:not([hidden])');
  ok((await pop.textContent('#rnum')).replace(' ', '') === L.code(ph.f.b, ph.f.e, N.getPublicKey(ph.sk)), 'the popup shows the phone\'s six digits'); await shot(pop, '3-code');
  relay(L.seal(N.generateSecretKey(), ph.f.e, { t: 'result', ok: true, p: 'from-a-stranger' }, now())); await pop.waitForTimeout(300);
  ok(await val(tab, '#pw') === '', 'a password from another phone is ignored');
  await tab.evaluate(() => { window.__ev = []; ['input', 'change'].forEach(t => document.getElementById('pw').addEventListener(t, () => window.__ev.push(t))); });
  ph.say({ t: 'result', ok: true, p: PW }); await pop.waitForSelector('#rend:not([hidden])'); await shot(pop, '4-done');
  ok(await val(tab, '#pw') === PW && await val(tab, '#pw2') === PW && await val(tab, '#email') === 'me@example.com', 'both password boxes and the username are filled');
  ok((await tab.evaluate(() => window.__ev.join())) === 'input,change', 'the page hears the change');
  await pop.waitForTimeout(200); const d = L.open(ph.sk, sent.at(-1).ev); ok(d.body.t === 'done' && d.body.filled === 3 && d.from === ph.f.e, 'the phone is told 3 boxes were filled');
  const kept = JSON.stringify(await sw.evaluate(async () => [await chrome.storage.local.get(null), await chrome.storage.session.get(null)]));
  ok(!kept.includes(PW) && !kept.includes('me@example.com'), 'no password or username in the extension\'s storage');
  ok(!(await pop.content()).includes(PW), 'no password in the popup'); o.b = ph.f.b; globalThis.b1 = ph.f.b; await close(o);
}
{ // a change
  const o = await open(at('change.html')); const { tab, pop } = o;
  ok(await pop.textContent('#pgo') === 'Change password' && await val(pop, '#user') === 'favilla-test', 'a change page offers Change password, with the username it carries');
  await pop.click('#pgo'); const ph = await scan(pop); ok(ph.f.op === 2 && ph.f.b === globalThis.b1, 'op 2, the same browser key as before');
  ph.say({ t: 'hello', v: 1 }); await pop.waitForSelector('#rcode:not([hidden])'); await shot(pop, '5-change');
  ph.say({ t: 'result', ok: true, p: PW, c: OLD }); await pop.waitForSelector('#rend:not([hidden])');
  ok(await val(tab, '#cur') === OLD && await val(tab, '#new') === PW && await val(tab, '#new2') === PW, 'current, new and confirm are each in their own box'); await close(o);
}
{ // a sign-in, the KEY's username replacing what was there; one relay down
  down = new Set(['nos.lol']); const o = await open(at('signin.html')); const { tab, pop } = o; await tab.fill('#email', 'wrong');
  ok(await pop.textContent('#pgo') === 'Sign in with my phone' && !await pop.isVisible('#user'), 'a sign-in page offers Sign in and asks for no username'); await pop.click('#pgo'); const ph = await scan(pop);
  ok(ph.f.op === 3 && ph.f.relays.join() === 'relay.damus.io,relay.primal.net', 'a relay that is down is left out of the QR');
  ph.say({ t: 'hello', v: 1 }); ph.say({ t: 'result', ok: true, u: 'right@example.com', p: PW }); await pop.waitForSelector('#rend:not([hidden])');
  ok(await val(tab, '#email') === 'right@example.com' && await val(tab, '#pw') === PW, 'username and password are filled'); await close(o); down = new Set();
}
{ // the tab goes to another site while the phone is asked
  const o = await open(at('signin.html')); const { tab, pop } = o; await pop.click('#pgo'); const ph = await scan(pop); ph.say({ t: 'hello', v: 1 }); await pop.waitForSelector('#rcode:not([hidden])');
  await tab.goto(at('signin.html', '127.0.0.1')); await tab.waitForTimeout(600);
  ph.say({ t: 'result', ok: true, p: PW }); await pop.waitForSelector('#rend:not([hidden])'); await shot(pop, '6-moved');
  ok(await val(tab, '#pw') === '' && await pop.textContent('#rtitle') === 'The page changed', 'another site in the tab: nothing is filled');
  await pop.waitForTimeout(200); ok(L.open(ph.sk, sent.at(-1).ev).body.filled === 0, 'and the phone is told 0'); await close(o);
}
{ // refusals, try again
  const o = await open(at('signin.html')); const { pop } = o; await pop.click('#pgo'); const a = await scan(pop); a.say({ t: 'hello', v: 1 }); a.say({ t: 'result', ok: false, why: 'locked' });
  await pop.waitForSelector('#rend:not([hidden])'); ok(/VAULT PIN/.test(await pop.textContent('#rtext')), 'locked: says what to do'); await shot(pop, '7-locked');
  await pop.click('#ragain'); await pop.waitForTimeout(300); const b = await scan(pop); ok(b.f.e !== a.f.e, 'Try again makes a fresh session key');
  await pop.click('#rcancel'); ok(await pop.isVisible('#pgo'), 'Cancel goes back'); await close(o);
}
{ // boxes
  let o = await open(at('one.html')); await o.pop.click('#pop1'); await o.pop.fill('#user', 'a@b.c'); await o.pop.click('#pgo'); let ph = await scan(o.pop); ph.say({ t: 'hello', v: 1 }); ph.say({ t: 'result', ok: true, p: PW }); await o.pop.waitForSelector('#rend:not([hidden])');
  ok(await val(o.tab, '[name=password]') === PW, 'an unmarked single password box is filled for a new login'); await close(o);
  o = await open(at('signup.html')); await o.pop.click('#pop3'); await o.pop.click('#pgo'); ph = await scan(o.pop); ph.say({ t: 'hello', v: 1 }); ph.say({ t: 'result', ok: true, p: PW, u: 'z' }); await o.pop.waitForSelector('#rend:not([hidden])');
  ok(await val(o.tab, '#pw') === PW && await val(o.tab, '#pw2') === PW, 'Sign in on a sign-up page fills both boxes (the way back after a missed fill)'); await close(o);
  o = await open(at('short.html')); await o.pop.fill('#user', 'a@b.c'); await o.pop.click('#pgo'); ph = await scan(o.pop); ph.say({ t: 'hello', v: 1 }); ph.say({ t: 'result', ok: true, p: PW }); await o.pop.waitForSelector('#rend:not([hidden])');
  ok(/takes 8 characters/.test(await o.pop.textContent('#rtext')), 'a box too short for the password is said plainly'); await close(o);
  o = await open(at('first.html')); ok(await o.pop.isDisabled('#pgo') && /email or username first/.test(await o.pop.textContent('#pnote')), 'a username-only page: go on to the password page'); await shot(o.pop, '8-first'); await close(o);
  o = await open(at('none.html')); ok(await o.pop.isDisabled('#pgo'), 'a page with no form: the button is off'); await close(o);
}
{ // the bench of 22 Dec: an older page script, still alive, in the tab
  const o = await open(at('signup.html')); const tid = await sw.evaluate(async u => (await chrome.tabs.query({})).find(t => t.url === u).id, at('signup.html'));
  await sw.evaluate(id => chrome.scripting.executeScript({ target: { tabId: id }, func: () => { window.__favillaContent.stop(); window.__favillaContent = { alive: () => true, stop() {} }; } }), tid);
  await o.pop.reload(); await o.pop.waitForTimeout(600); ok(await o.pop.isEnabled('#pgo') && await o.pop.textContent('#pgo') === 'Make a new password', 'an old page script is replaced, the boxes are found');
  ok(await o.tab.locator('div[data-favilla]').count() === 1, 'and there is one Favilla button in the page'); await close(o);
  ok(JSON.parse(fs.readFileSync(path.join(ext, 'manifest.json'))).version === /var VER = '([^']+)'/.exec(fs.readFileSync(path.join(ext, 'content.js'), 'utf8'))[1], 'content.js carries the manifest\'s version');
}
{ // the button in the login box, no KEY on this computer: the pop-up opens on the QR
  await sw.evaluate(() => { self.__opened = 0; const real = chrome.action.openPopup.bind(chrome.action); self.__real = real; chrome.action.openPopup = async o => { self.__opened++; if (self.__old) throw new Error('old'); }; });
  const press = async tab => { await tab.bringToFront(); const b = await tab.locator('div[data-favilla]').boundingBox(); await tab.mouse.click(b.x + b.width / 2, b.y + b.height / 2); await tab.waitForTimeout(500); };
  for (const [page, op, user] of [['signup.html', 1, 'me@example.com'], ['signin.html', 3, '']]) {
    const url = at(page), tab = await ctx.newPage(); await tab.goto(url); await tab.waitForTimeout(700); if (user) await tab.fill('#email', user);
    const n = await sw.evaluate(() => self.__opened); await press(tab); ok(await sw.evaluate(() => self.__opened) === n + 1, page + ': the button in the box opens the pop-up');
    const tid = await sw.evaluate(async u => (await chrome.tabs.query({})).find(t => t.url === u).id, url);
    const pop = await ctx.newPage(); await pop.setViewportSize({ width: 340, height: 600 });
    await pop.addInitScript(t => { const q = chrome.tabs.query.bind(chrome.tabs); chrome.tabs.query = async o => o && o.active ? [await chrome.tabs.get(t)] : q(o); let f; Object.defineProperty(window, 'qrcode', { configurable: true, get: () => f, set: mk => { f = Object.assign(function (a, b) { const x = mk(a, b), add = x.addData.bind(x); x.addData = (s, m) => { window.__qr = s; add(s, m); }; return x; }, mk); } }); }, tid);
    await pop.goto(`chrome-extension://${id}/popup.html`); await pop.waitForSelector('#rqr:not([hidden])', { timeout: 9000 }).catch(() => {});
    ok(await pop.isVisible('#pqr'), page + ': and it is on the QR with no more clicks');
    const f = L.readQr(await pop.evaluate(() => window.__qr), now()); ok(f.op === op && f.user === user, page + ': the right job, with the username from the page');
    await pop.reload(); await pop.waitForTimeout(700); ok(await pop.isVisible('#pgo') && !await pop.isVisible('#pqr'), page + ': opened by hand later, it waits to be asked');
    await pop.close(); await tab.close(); subs = [];
  }
  const tab = await ctx.newPage(); await tab.goto(at('signup.html')); await tab.waitForTimeout(700); await tab.click('#pw'); await tab.waitForTimeout(300);
  const n = await sw.evaluate(() => self.__opened); await tab.evaluate(() => document.querySelector('div[data-favilla]').click()); await tab.waitForTimeout(400);
  ok(await sw.evaluate(() => self.__opened) === n, 'the page itself cannot press the button'); await tab.close();
  const tab2 = await ctx.newPage(); await tab2.goto(at('signin.html')); await tab2.waitForTimeout(700); ok(await sw.evaluate(() => self.__opened) === n, 'a sign-in page on its own opens nothing');
  await sw.evaluate(() => { self.__old = true; }); await press(tab2); ok(!(await sw.evaluate(() => chrome.storage.session.get('phoneAsk'))).phoneAsk, 'a Chrome that cannot open it leaves nothing behind'); await tab2.close();
  await sw.evaluate(() => { chrome.action.openPopup = self.__real; });
  // and once with Chrome's own openPopup
  const tab3 = await ctx.newPage(); await tab3.goto(at('signin.html')); await tab3.waitForTimeout(700); await press(tab3); await tab3.waitForTimeout(800);
  const seen = await sw.evaluate(async () => (await chrome.runtime.getContexts({ contextTypes: ['POPUP'] })).length); console.log(seen ? 'ok:   Chrome opened its real pop-up' : 'note: Chrome did not open a real pop-up in this headless run'); await tab3.close(); subs = [];
}
{ // no relay at all; Options
  down = new Set(['nos.lol', 'relay.damus.io', 'relay.primal.net']); const o = await open(at('signin.html')); await o.pop.click('#pgo'); await o.pop.waitForSelector('#rend:not([hidden])', { timeout: 13000 });
  ok(await o.pop.textContent('#rtitle') === 'No connection', 'no relay: no QR, and it says so'); await close(o); down = new Set();
  const p = await ctx.newPage(); await p.setViewportSize({ width: 700, height: 1100 }); await p.goto(`chrome-extension://${id}/probe.html`); await p.waitForTimeout(300);
  await p.click('#advanced>summary'); await p.fill('#relays', 'wss://Relay.Example.com/\nnos.lol'); await p.click('#relaysave'); await p.waitForTimeout(150);
  ok((await val(p, '#relays')) === 'relay.example.com\nnos.lol', 'Options tidies and keeps the relays'); await p.fill('#relays', 'http://x/y'); await p.click('#relaysave'); ok(/Not a relay/.test(await p.textContent('#relayhint')), 'and refuses a bad one'); await p.click('#relayreset');
  if (shots) await p.screenshot({ path: path.join(shots, '9-options.png'), fullPage: true });
  await p.click('#linkforget'); await p.waitForTimeout(150); ok(!(await sw.evaluate(() => chrome.storage.local.get('linkKey'))).linkKey, 'Reset phone pairing drops the browser key');
  const o2 = await open(at('signin.html')); await o2.pop.click('#keyqr>summary'); await o2.pop.waitForSelector('#qr', { state: 'visible', timeout: 3000 }).catch(() => {}); await shot(o2.pop, '10-camera'); ok(await o2.pop.isVisible('#qr') && await o2.pop.isVisible('#user'), 'the KEY\'s camera code is still there'); await close(o2);
}
ok(!errs.length, 'no errors on the extension\'s pages' + (errs.length ? ': ' + errs.join(' | ') : ''));
console.log(bad ? `\n${bad} FAILED` : '\nall passed'); await ctx.close(); srv.close(); process.exit(bad ? 1 : 0);
