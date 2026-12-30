// usb_test.mjs - the pop-up and Settings with a KEY on USB (0.8.0, 0.9.0). dev.js is replaced by a pretend KEY here
// (WebHID needs real hardware); the pages, their words and what they ask for are the shipped code.
//   NODE_PATH=$(npm root -g) node extension/tests/usb_test.mjs [folder for screenshots]
import { createRequire } from 'node:module';
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path'; import os from 'node:os';
import { fileURLToPath } from 'node:url';
const { chromium } = createRequire(import.meta.url)('playwright');
const here = path.dirname(fileURLToPath(import.meta.url)), ext = path.join(here, '../favilla-login'), shots = process.argv[2];
let bad = 0; const ok = (c, t) => { console.log((c ? 'ok:   ' : 'FAIL: ') + t); if (!c) bad++; };
const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); try { r.end(fs.readFileSync(path.join(here, '../test-pages', path.basename(q.url)))); } catch { r.end('no'); } }).listen(0), port = srv.address().port;
const ctx = await chromium.launchPersistentContext(fs.mkdtempSync(path.join(os.tmpdir(), 'fv-')), { channel: 'chromium', headless: true, args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, '--no-sandbox'], deviceScaleFactor: 2 });
const sw = ctx.serviceWorkers()[0] || await ctx.waitForEvent('serviceworker'), id = sw.url().split('/')[2], errs = [];
const url = `http://localhost:${port}/signin.html`, tab = await ctx.newPage(); await tab.goto(url); await tab.waitForTimeout(500);
const tid = await sw.evaluate(async u => (await chrome.tabs.query({})).find(t => t.url === u).id, url);
// key: { paired, here, life, answer, pairErr }
const fake = ([tid, key]) => {
  if (tid) { const q = chrome.tabs.query.bind(chrome.tabs); chrome.tabs.query = async o => o && o.active ? [await chrome.tabs.get(tid)] : q(o); }
  window.__key = key; window.__asked = []; const ls = []; window.__event = s => ls.forEach(f => f({ s }));
  const P = () => key.paired ? { id: new Uint8Array(8), k: new Uint8Array(32), ctr: 1, keyId: 'a1b2c3d4e5f60708' } : null;
  const D = { hasHid: () => key.hid !== false, device: () => key.here ? {
      addEventListener() {}, removeEventListener() {}, sendReport: async () => {} } : null, find: async () => D.device(), drop() {},
    choose: async () => { if (!key.none) key.here = true; return D.device(); }, getPair: async () => P(), forget: async () => { key.paired = false; },
    onEvent: f => ls.push(f), openEvent: async m => ({ status: m.s, ctr: 1 }),
    request: async (c) => { window.__asked.push(c); const C = window.FavillaChan.C; if (c === C.HELLO) { const b = new Uint8Array(18); b[1] = key.life; b.set([49, 49, 106, 104], 2); return { type: C.R_HELLO, status: 0, body: b }; } return { type: 0, status: key.answer || 0, body: new Uint8Array(1) }; },
    pair: async () => key.pairErr ? { error: key.pairErr } : { code: '482913', id: 'x', done: new Promise(r => { window.__ok = s => { if (s === 0) key.paired = true; r(s); }; }) } };
  Object.defineProperty(window, 'FavillaDev', { get: () => D, set() {} });
};
async function open(file, key, w) { const p = await ctx.newPage(); p.on('pageerror', e => errs.push(e.message)); p.on('console', m => { if (m.type() === 'error') errs.push(m.text()); }); await p.setViewportSize({ width: w, height: 600 }); await p.addInitScript(fake, [file === 'popup.html' ? tid : 0, key]); await p.goto(`chrome-extension://${id}/${file}`); await p.waitForTimeout(600); return p; }
const shot = async (p, n, w) => { const h = await p.evaluate(() => Math.ceil(document.body.getBoundingClientRect().height)); if (shots) { await p.setViewportSize({ width: w, height: Math.max(h, 100) }); await p.screenshot({ path: path.join(shots, n + '.png') }); } return h; };
const T = (p, s) => p.textContent(s);

{ // plugged in, ready
  const p = await open('popup.html', { paired: true, here: true, life: 2 }, 340);
  ok(await T(p, '#plug') === 'Plugged in' && await T(p, '#sline') === 'Ready to sign in' && await T(p, '#phost') === 'localhost', 'plugged in: says so, and that it is ready for this site');
  ok(await p.isVisible('#kin') && await p.isVisible('#knew') && !await p.isVisible('#pgo') && await p.isVisible('#phother'), 'the KEY\'s two buttons show; the phone is one row');
  ok(await shot(p, 'u1-ready', 340) <= 600, 'it fits a pop-up with no scrolling');
  await p.click('#phother'); ok(await p.isVisible('#pgo') && await p.isEnabled('#pgo'), 'the phone row opens the phone\'s button'); await shot(p, 'u2-phone-open', 340); await p.click('#phother'); ok(!await p.isVisible('#pgo'), 'and closes it');
  await p.click('#keyqr>summary'); ok(await p.isVisible('#qr') && await p.isVisible('#otpwrap') && await p.isVisible('#rcwrap'), 'More options has the camera code, the setup key and the recovery codes'); await shot(p, 'u3-more', 340);
  await p.click('#otpwrap>summary'); await p.fill('#otpkey', 'JBSW Y3DP EHPK 3PXP'); ok(/setup code/.test(await T(p, '#oh')), 'a setup key is taken'); await p.fill('#otpkey', 'JBSW 1'); ok(await p.locator('#oh.bad').count() === 1 && await p.isVisible('#empty'), 'a wrong one is not'); await p.fill('#otpkey', ''); await p.click('#otpwrap>summary');
  await p.click('#rcwrap>summary'); await p.fill('#rccodes', 'abcde-12345\nfghij-67890'); ok(/holds the codes/.test(await T(p, '#rch')), 'recovery codes are taken'); await shot(p, 'u4-codes', 340); await p.click('#keyqr>summary');
  await p.click('#kin'); await p.waitForTimeout(100); ok(await p.locator('#udo li').count() === 2 && !await p.isVisible('#home'), 'Sign in: two steps, nothing else'); await shot(p, 'u5-steps', 340);
  await p.evaluate(() => window.__event(3)); await p.waitForTimeout(50); ok(await T(p, '#uline') === 'No saved login', 'the KEY\'s answer replaces the steps'); await shot(p, 'u6-none', 340);
  await p.click('#uback'); await p.click('#knew'); await p.waitForTimeout(100); ok(await p.locator('#udo li').count() === 3, 'Save a new login: three steps');
  ok(await p.evaluate(() => JSON.stringify(window.__asked) === JSON.stringify([FavillaChan.C.HELLO, FavillaChan.C.SIGN_IN, FavillaChan.C.NEW_LOGIN])), 'and the KEY was asked those things only'); await p.close();
}
for (const [life, say] of [[1, 'Enter the VAULT PIN on your KEY'], [4, 'Restart your KEY and choose VAULT']]) { const p = await open('popup.html', { paired: true, here: true, life, answer: life === 1 ? 5 : 4 }, 340); ok(await T(p, '#sline') === say, 'mode ' + life + ': ' + say); await p.click('#kin'); await p.waitForTimeout(80); ok(await p.isVisible('#kstat.bad') && await p.isVisible('#kin'), 'and a refusal is said in place'); await shot(p, 'u7-mode' + life, 340); await p.close(); }
{ const p = await open('popup.html', { paired: true, here: true, life: 3 }, 340); ok(await T(p, '#sline') === 'Your KEY is in NOSTR mode' && /choose VAULT/.test(await T(p, '#kstat')) && !await p.isVisible('#kin') && !await p.isVisible('#user') && await p.isVisible('#phother'), 'NOSTR mode over USB: no password buttons that cannot work'); await shot(p, 'u10-nostr', 340); await p.close(); }
{ let p = await open('popup.html', { paired: true, here: false }, 340); ok(await T(p, '#plug') === 'Not plugged in' && await p.isVisible('#pgo') && !await p.isVisible('#setup'), 'paired, unplugged: the phone is the way'); await shot(p, 'u8-unplugged', 340); await p.close();
  p = await open('popup.html', { paired: false }, 340); ok(!await p.isVisible('#plug') && await p.isVisible('#setup'), 'never paired: a row to set it up'); await shot(p, 'u9-new', 340); await p.close();
  p = await open('popup.html', { hid: false }, 340); ok(!await p.isVisible('#setup') && await p.isVisible('#pgo'), 'a browser with no USB does not offer it'); await p.close(); }
{ // Settings: pairing
  const p = await open('probe.html', { paired: false, none: true }, 700); ok(await T(p, '#title') === 'Pair this browser' && !await p.isVisible('#signpage') && !await p.isVisible('#keypage'), 'Settings, not paired: the pairing page'); await shot(p, 's1-pair', 700);
  await p.click('#pair'); await p.waitForTimeout(100); ok(/Nothing picked/.test(await T(p, '#msg')) && await p.isEnabled('#pair'), 'nothing picked: says so, and can go again');
  await p.evaluate(() => { window.__key.none = false; window.__key.pairErr = 10; }); await p.click('#pair'); await p.waitForTimeout(100); ok(/not ready to pair/.test(await T(p, '#msg')), 'the KEY not on its pairing page: says where to go'); await shot(p, 's2-notready', 700);
  await p.evaluate(() => { window.__key.pairErr = 0; }); await p.click('#pair'); await p.waitForTimeout(100); ok(await T(p, '#code') === '482 913', 'the six digits show'); await shot(p, 's3-code', 700);
  await p.evaluate(() => window.__ok(0)); await p.waitForTimeout(150); ok(await T(p, '#title') === 'Settings' && await T(p, '#state') === 'Paired and plugged in' && !await p.isVisible('#codeBox') && !await p.isVisible('#pairpage'), 'ENTER on the KEY: paired, and the page is Settings'); await p.close();
}
{ // Settings: paired
  await sw.evaluate(() => chrome.storage.local.set({ noAuto: ['example.com', 'bank.example.com'] }));
  const p = await open('probe.html', { paired: true, here: true, life: 2 }, 700); ok(await T(p, '#offcount') === '2 sites' && await p.isChecked('#auto'), 'Settings, paired: automatic asks on, 2 sites off'); await shot(p, 's4-settings', 700);
  await p.click('#offwrap>summary'); await p.click('#offlist .act >> nth=0'); await p.waitForTimeout(100); ok(await T(p, '#offcount') === '1 site', 'a site can be asked again');
  await p.click('#auto'); await p.waitForTimeout(80); ok((await sw.evaluate(() => chrome.storage.local.get('auto'))).auto === false, 'the switch turns automatic asks off');
  await p.click('#privacy>summary'); await p.click('#advanced>summary'); ok(await p.isVisible('#klogCopy') && await p.isEnabled('#flash') && await p.isVisible('#relays'), 'Advanced has the relays, the log and Flash mode'); await p.click('#test'); await p.waitForTimeout(80); ok(/firmware drop 11jh/.test(await T(p, '#msg')), 'the link test names the KEY\'s firmware'); await shot(p, 's5-advanced', 700);
  await p.click('#forget'); ok(await p.isVisible('#keypage') && /again/.test(await T(p, '#forget')), 'Unpair asks twice'); await p.click('#forget'); await p.waitForTimeout(150); ok(await T(p, '#title') === 'Pair this browser', 'then it is unpaired'); await p.close();
  const n = await open('probe.html', { paired: true, here: false }, 420); ok(await n.isVisible('#connect') && await n.evaluate(() => document.documentElement.scrollWidth <= 420), 'unplugged: Connect; a narrow window does not scroll sideways'); await shot(n, 's6-narrow', 420); await n.close();
}
ok(!errs.length, 'no errors' + (errs.length ? ': ' + errs.join(' | ') : '')); console.log(bad ? `\n${bad} FAILED` : '\nall passed'); await ctx.close(); srv.close(); process.exit(bad ? 1 : 0);
