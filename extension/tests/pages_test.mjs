// pages_test.mjs - page by page (op 4) in a real Chromium: one scan, several pages, the pop-up
// closed after the scan. The relay and the phone are stand-ins here; the rest is the shipped code.
//   NODE_PATH=$(npm root -g) node extension/tests/pages_test.mjs [folder for screenshots]
import { createRequire } from 'node:module';
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path'; import os from 'node:os'; import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
const { chromium } = createRequire(import.meta.url)('playwright');
const here = path.dirname(fileURLToPath(import.meta.url)), ext = path.join(here, '../favilla-login'), shots = process.argv[2];
const box = { TextEncoder, TextDecoder, crypto: globalThis.crypto, btoa, atob, Uint8Array, console }; box.self = box; box.globalThis = box; vm.createContext(box);
for (const f of ['nostr.js', 'link.js']) vm.runInContext(fs.readFileSync(path.join(ext, f), 'utf8'), box);
const L = box.FavillaLink, N = box.FavillaNostr, now = () => Math.floor(Date.now() / 1000), wait = ms => new Promise(r => setTimeout(r, ms));
let bad = 0; const ok = (c, t) => { console.log((c ? 'ok:   ' : 'FAIL: ') + t); if (!c) bad++; };
const P = (t, b) => `<!doctype html><title>${t}</title><body style="font:16px sans-serif;padding:40px;max-width:420px"><h1>${t}</h1>${b}`;
const pages = {
  '/email': P('Welcome', '<p>Sign in or create an account</p><form action="/pass"><label>What\'s your email address<br><input id="email" type="email" name="email" placeholder="Email" style="width:300px;height:40px"></label><button>Continue</button></form>'),
  '/pass': P('Enter your password', '<form action="/code"><input id="pw" type="password" name="password" autocomplete="current-password" style="width:300px;height:40px"><button>Sign in</button></form>'),
  '/code': P('Verification code', '<form action="/in">' + '<input class="d" inputmode="numeric" maxlength="1" style="width:30px;height:40px">'.repeat(6) + '<button>Verify</button></form>'),
  '/email2': P('Welcome', '<p>Sign in or create an account</p><form action="/newpass"><label>Email address<br><input id="email" type="email" name="email" style="width:300px;height:40px"></label><button>Continue</button></form>'),
  '/newpass': P('Create your account', '<form action="/in"><input id="pw" type="password" name="password" autocomplete="new-password" style="width:300px;height:40px"><button>Create account</button></form>'),
  '/spa': P('Sign in', '<form onsubmit="return false"><input id="email" type="email" autocomplete="username" style="width:300px;height:40px"><button onclick="setTimeout(()=>{document.querySelector(\'form\').innerHTML=\'<input id=pw type=password style=width:300px;height:40px>\'},50)">Next</button></form>'),
  '/two': P('Sign in', '<form action="/shop"><input id="email" type="email" autocomplete="username" style="width:300px;height:40px"><input id="pw" type="password" autocomplete="current-password" style="width:300px;height:40px"><button>Sign in</button></form>'),
  // every step in one page, the others hidden (as mail.favillakey.io): hidden words about a second step are not a second step
  '/one': P('Demo', '<section id="s1"><h2>Sign in</h2><input id="email" type="email" autocomplete="username" style="width:300px;height:40px"><input id="pw" type="password" autocomplete="current-password" style="width:300px;height:40px"><button onclick="s1.style.display=\'none\';s3.style.display=\'block\'">Sign in</button></section><section id="s2" style="display:none"><h2>Two-step sign-in</h2><input autocomplete="one-time-code" maxlength="6"></section><section id="s4" style="display:none"><h2>Turn on 2FA codes</h2></section><section id="s3" style="display:none"><h2>Welcome</h2><h2>Inbox</h2></section>'),
  '/shop': P('My account', '<form action="/in"><label>Get our news<br><input id="news" type="email" name="email" placeholder="Email" style="width:300px;height:40px"></label><button>Subscribe</button></form>'),
  '/choose': P('Verify it is you', '<a href="/code">Text me</a>'),
  '/in': P('You are in', '')
};
const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end(pages[q.url.split('?')[0]] || 'no'); }).listen(0), port = srv.address().port, at = (p, h = 'localhost') => `http://${h}:${port}${p}`;
const ctx = await chromium.launchPersistentContext(fs.mkdtempSync(path.join(os.tmpdir(), 'fv-')), { channel: 'chromium', headless: true, args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, '--no-sandbox'], viewport: { width: 900, height: 600 } });
const sw = ctx.serviceWorkers()[0] || await ctx.waitForEvent('serviceworker'), id = sw.url().split('/')[2];
await sw.evaluate(async () => {
  self.__out = []; self.__ws = new Set();
  self.WebSocket = class { constructor(u) { this.url = u; this.readyState = 0; self.__ws.add(this); setTimeout(() => { this.readyState = 1; this.onopen && this.onopen(); }, 20); } send(m) { const j = JSON.parse(m); if (j[0] === 'REQ') setTimeout(() => this.onmessage({ data: JSON.stringify(['EOSE', j[1]]) }), 10); else if (j[0] === 'EVENT') self.__out.push(j[1]); } close() { self.__ws.delete(this); this.readyState = 3; } };
  chrome.action.openPopup = async () => { self.__opened = (self.__opened || 0) + 1; };
});
const relay = ev => sw.evaluate(e => self.__ws.forEach(w => w.onmessage && w.onmessage({ data: JSON.stringify(['EVENT', 'bl', e]) })), ev);
const status = async () => sw.evaluate(() => self.__ws.size);

async function begin(url, typed) {
  await sw.evaluate(() => { self.__out = []; });
  const tab = await ctx.newPage(); await tab.goto(url); await wait(700); if (typed) { await tab.fill('#email', typed); }
  const tid = await sw.evaluate(async u => (await chrome.tabs.query({})).find(t => t.url === u).id, url);
  const init = t => { const q = chrome.tabs.query.bind(chrome.tabs); chrome.tabs.query = async o => o && o.active ? [await chrome.tabs.get(t)] : q(o); let f; Object.defineProperty(window, 'qrcode', { configurable: true, get: () => f, set: mk => { f = Object.assign(function (a, b) { const x = mk(a, b), add = x.addData.bind(x); x.addData = (s, m) => { if (/link/.test(s)) window.__qr = s; add(s, m); }; return x; }, mk); } }); };
  const popup = async () => { const p = await ctx.newPage(); await p.setViewportSize({ width: 324, height: 600 }); await p.addInitScript(init, tid); await p.goto(`chrome-extension://${id}/popup.html`); await wait(600); return p; };
  const pop = await popup(); return { tab, pop, popup, tid };
}
let shotQr = false;
async function scan(pop) {
  await pop.waitForSelector('#rqr:not([hidden])', { timeout: 9000 }); const uri = await pop.evaluate(() => window.__qr), f = L.readQr(uri, now()), sk = N.generateSecretKey(), seen = new Set();
  if (!shotQr) { shotQr = true; await shot(pop, 'p2-qr'); }
  const say = b => relay(L.seal(sk, f.e, b, now()));
  const next = async (t, ms = 4000) => { const end = Date.now() + ms; while (Date.now() < end) { for (const ev of await sw.evaluate(() => self.__out)) { if (seen.has(ev.id)) continue; let m; try { m = L.open(sk, ev); } catch { continue; } if (m.body.t !== t) continue; seen.add(ev.id); return m.body; } await wait(60); } return null; };
  await say({ t: 'hello', v: 1, n: 'iPhone' }); return { uri, f, sk, say, next };
}
const shot = async (p, n) => { if (shots) await p.screenshot({ path: path.join(shots, n + '.png') }); };
const press = async tab => { await tab.bringToFront(); const b = await tab.locator('div[data-favilla]').boundingBox(); await tab.mouse.click(b.x + b.width / 2, b.y + b.height / 2); await wait(400); };
const finish = async o => { await o.tab.close(); await wait(1800); };
const PW = 'Vk7#mTq2-xLw9!pRz4', ME = 'me@example.com';

{ // email page, password page, code page
  const o = await begin(at('/email')); ok(await o.pop.isEnabled('#pgo') && !await o.pop.isVisible('#pops'), 'the button works on a page that asks only for the email'); await shot(o.pop, 'p1-home');
  await o.pop.click('#pgo'); const ph = await scan(o.pop);
  ok(ph.uri.startsWith('https://favillakey.io/link/#') && ph.f.op === 4 && ph.f.user === '', 'the QR is op 4, in the camera form');
  await o.pop.waitForSelector('#rcode:not([hidden])'); ok((await o.pop.textContent('#rnum')).replace(' ', '') === L.code(ph.f.b, ph.f.e, N.getPublicKey(ph.sk)), 'the six digits are shown');
  let a = await ph.next('ask'); ok(a && a.w === 'user' && a.i === 1, 'the phone is asked for the username alone'); await wait(200); await shot(o.pop, 'p3-code'); await o.pop.close();
  await ph.say({ t: 'got', i: 1, ok: true, u: ME }); let d = await ph.next('done'); ok(d && d.filled === 1 && await o.tab.inputValue('#email') === ME, 'with the pop-up closed, the email is filled'); await wait(200); await shot(o.tab, 'p4-email');
  const mem = async () => JSON.stringify(await sw.evaluate(async () => [await chrome.storage.local.get(null), await chrome.storage.session.get(null)]));
  await o.tab.click('button'); a = await ph.next('ask'); ok(a && a.w === 'login' && a.i === 2 && a.u === ME, 'the password page asks by itself, for the same login'); await wait(200); await shot(o.tab, 'p5-pass');
  const again = await o.popup(); ok(await again.isVisible('#rcode') && /ENTER/.test(await again.textContent('#rphone')), 'the pop-up opened again shows where it is up to'); await again.close();
  await ph.say({ t: 'got', i: 2, ok: true, p: PW }); d = await ph.next('done'); ok(d && d.filled === 1 && await o.tab.inputValue('#pw') === PW, 'the password is filled');
  ok(!(await mem()).includes(PW) && !(await mem()).includes(ME), 'no password or username in storage');
  await o.tab.click('button'); a = await ph.next('ask'); ok(a && a.w === 'code' && a.i === 3, 'the code page asks for the code');
  await ph.say({ t: 'got', i: 3, ok: true, o: '492039' }); await ph.next('done'); ok((await o.tab.locator('.d').evaluateAll(e => e.map(x => x.value).join(''))) === '492039', 'one digit in each box');
  ok(await ph.next('end'), 'and the phone is told it is over'); await wait(1700); ok(await status() === 0, 'the relay lines are closed'); await finish(o);
}
{ // a new account: the KEY has none, the owner types the email
  const o = await begin(at('/email2')); await o.pop.click('#pgo'); const ph = await scan(o.pop); await ph.next('ask'); await o.pop.close();
  await ph.say({ t: 'got', i: 1, ok: false, why: 'no-login' }); await wait(300); await o.tab.fill('#email', 'new@example.com'); await o.tab.click('button');
  const a = await ph.next('ask'); ok(a && a.w === 'new' && a.u === 'new@example.com', 'no login: the typed email goes with the new password on the next page');
  await ph.say({ t: 'got', i: 2, ok: true, p: PW }); await ph.next('done'); ok(await o.tab.inputValue('#pw') === PW, 'and it is filled'); await finish(o);
}
{ // already typed; a page that changes in place; going on by hand; a refusal and the button
  let o = await begin(at('/email'), ME); await o.pop.click('#pgo'); let ph = await scan(o.pop); ok(await ph.next('ask', 1200) === null, 'an email already typed is not asked for'); await o.pop.close(); await o.tab.click('button');
  let a = await ph.next('ask'); ok(a && a.w === 'login' && a.u === ME, 'the next page asks for that login');
  await ph.say({ t: 'got', i: 1, ok: false, why: 'timeout' }); ok(await ph.next('ask', 1200) === null, 'after a timeout it does not nag'); await press(o.tab); a = await ph.next('ask'); ok(a && a.w === 'login' && a.i === 2, 'the button in the box asks again, with no new scan');
  await ph.say({ t: 'got', i: 1, ok: true, p: 'late' }); await wait(300); ok(await o.tab.inputValue('#pw') === '', 'a late answer to the old ask is ignored');
  await ph.say({ t: 'end' }); await wait(300); ok(await sw.evaluate(() => true) && await o.tab.inputValue('#pw') === '', 'stopped on the phone'); await finish(o);
  o = await begin(at('/spa')); await o.pop.click('#pgo'); ph = await scan(o.pop); await ph.next('ask'); await o.pop.close(); await o.tab.fill('#email', ME); await o.tab.click('button'); await wait(700);
  await ph.say({ t: 'got', i: 1, ok: true, u: ME }); a = await ph.next('ask'); ok(a && a.w === 'login', 'the owner went on by hand: the password box now on the page is asked for'); await ph.say({ t: 'got', i: 2, ok: true, p: PW }); await ph.next('done'); ok(await o.tab.inputValue('#pw') === PW, 'and filled, on a page that changes in place'); await finish(o);
}
{ // signed in: the phone is told soon, and not before
  for (const dest of ['/shop', '/in']) {
    const o = await begin(at('/two')); await o.pop.click('#pgo'); const ph = await scan(o.pop); await ph.next('ask'); await o.pop.close(); await ph.say({ t: 'got', i: 1, ok: true, u: ME, p: PW }); await ph.next('done');
    ok(await ph.next('end', 7000) === null, 'still on the sign-in page: the phone is not told it is over');
    const t = Date.now(); if (dest === '/shop') await o.tab.click('button'); else await o.tab.goto(at(dest)); ok(await ph.next('end', 9000), `signed in (${dest}): the phone is told after ${((Date.now() - t) / 1000).toFixed(1)} s`);
    ok(await ph.next('ask', 300) === null, 'and a newsletter box is not asked for'); await finish(o);
  }
  { const o = await begin(at('/one')); await o.pop.click('#pgo'); const ph = await scan(o.pop); await ph.next('ask'); await o.pop.close(); await ph.say({ t: 'got', i: 1, ok: true, u: ME, p: PW }); await ph.next('done');
    await o.tab.click('button'); ok(await ph.next('end', 9000), 'one page with a hidden two-step section: the phone is told'); await finish(o); }
  const o = await begin(at('/two')); await o.pop.click('#pgo'); const ph = await scan(o.pop); await ph.next('ask'); await o.pop.close(); await ph.say({ t: 'got', i: 1, ok: true, u: ME, p: PW }); await ph.next('done');
  await o.tab.goto(at('/choose')); ok(await ph.next('end', 7000) === null, 'a page that asks how to verify keeps it open'); await o.tab.click('a'); const a = await ph.next('ask'); ok(a && a.w === 'code', 'and the code page then asks'); await finish(o);
}
{ // another site; the pop-up's Stop; the tab closed
  let o = await begin(at('/email')); await o.pop.click('#pgo'); let ph = await scan(o.pop); await ph.next('ask'); await o.tab.goto(at('/pass', '127.0.0.1')); await wait(700);
  await ph.say({ t: 'got', i: 1, ok: true, u: ME }); await wait(500); ok(await o.tab.inputValue('#pw') === '' && await ph.next('ask', 1200) === null, 'another site in the tab: nothing filled, nothing asked');
  await o.pop.click('#rcancel'); ok(await ph.next('end') && await o.pop.isVisible('#pgo'), 'Stop ends it on both sides'); await o.pop.close(); await finish(o);
  o = await begin(at('/pass')); await o.pop.click('#pgo'); ph = await scan(o.pop); const a = await ph.next('ask'); ok(a && a.w === 'login', 'a plain sign-in page uses it too, so a code page can follow'); await o.pop.close(); await o.tab.close(); ok(await ph.next('end'), 'closing the tab ends it'); await wait(1800); ok(await status() === 0, 'nothing left open');
}
console.log(bad ? `\n${bad} FAILED` : '\nall passed'); await ctx.close(); srv.close(); process.exit(bad ? 1 : 0);
