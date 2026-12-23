// pwa_report_test.mjs - Report, and what mute hides, in the real page in a real Chromium (issue #70).
// The KEY (deviceApi) and the relay are stand-ins; everything else is the shipped page.
//   NODE_PATH=$(npm root -g) node tests/pwa_report_test.mjs [folder for screenshots]
import { createRequire } from 'node:module';
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path'; import { fileURLToPath } from 'node:url';
const require = createRequire(import.meta.url), { chromium } = require('playwright');
const here = path.dirname(fileURLToPath(import.meta.url)), shots = process.argv[2];
let bad = 0; const ok = (c, t) => { console.log((c ? 'ok:   ' : 'FAIL: ') + t); if (!c) bad++; };
const srv = http.createServer((q, r) => { if (q.url.split('?')[0] === '/') { r.setHeader('content-type', 'text/html; charset=utf-8'); r.end(fs.readFileSync(path.join(here, '../src/pwa.html'))); } else { r.statusCode = 404; r.end('{}'); } }).listen(0);
const br = await chromium.launch({ args: ['--no-sandbox'] });
const ctx = await br.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, colorScheme: 'dark' });
const sent = []; const errs = [];
await ctx.routeWebSocket(/^wss?:/, ws => ws.onMessage(m => { const j = JSON.parse(m); if (j[0] === 'EVENT') { sent.push(j[1]); ws.send(JSON.stringify(['OK', j[1].id, true, ''])); } else if (j[0] === 'REQ') ws.send(JSON.stringify(['EOSE', j[1]])); }));
const p = await ctx.newPage(); p.on('pageerror', e => errs.push(e.message)); p.on('console', m => { if (/Content Security Policy.*script/i.test(m.text())) errs.push(m.text()); });
await p.goto(`http://localhost:${srv.address().port}/`); await p.waitForTimeout(1500); await p.evaluate(() => document.querySelectorAll('[id*=boot],[class*=boot-]').forEach(e => { if (getComputedStyle(e).position === 'fixed') e.style.display = 'none'; }));
const setup = () => p.evaluate(() => {
  const T = NostrTools, sk = n => new Uint8Array(32).fill(n), pk = n => T.getPublicKey(sk(n)); window.__pk = pk;
  state.pubkeyHex = pk(1); window.__no = false;
  deviceApi = window.deviceApi = async (u, o) => { if (u !== '/sign') return {}; if (__no) return { status: 'rejected' }; const b = JSON.parse(o.body); const s = T.finalizeEvent({ kind: b.event.kind, created_at: b.event.created_at, tags: b.event.tags, content: b.event.content }, sk(1)); return { status: 'approved', sig: s.sig }; };
  const now = Math.floor(Date.now() / 1000), mk = (n, c, t, a) => T.finalizeEvent({ kind: 1, created_at: now - a, tags: t || [], content: c }, sk(n));
  [[1, 'Owner'], [2, 'Riley'], [3, 'Sam <b>Poster</b>'], [4, 'Alex']].forEach(x => state.profiles[pk(x[0])] = { name: x[1], display_name: x[1] });
  const A = mk(2, 'Buy my coins now', null, 60), B = mk(3, 'A nice day on the river', null, 90), C = mk(2, 'More coins, cheap', null, 120), M = mk(1, 'My own post', null, 30);
  const R1 = mk(2, 'Coins in your thread', [['e', B.id, '', 'root'], ['p', B.pubkey]], 20), R2 = mk(4, 'Lovely photo', [['e', B.id, '', 'root'], ['p', B.pubkey]], 10);
  window.__n = { A, B, C, M, R1, R2 };
  document.querySelectorAll('.app-section').forEach(s => s.classList.remove('active')); document.getElementById('section-feed').classList.add('active');
  document.getElementById('feed').innerHTML = '';
  [M, A, B, C].forEach(e => { if (!state.notes.find(n => n.id === e.id)) state.notes.push(e); renderNote(e); });
  const st = document.getElementById('__t') || document.head.appendChild(Object.assign(document.createElement('style'), { id: '__t' }));
});
await setup();
const vis = id => p.evaluate(i => { const e = document.getElementById('note-' + i); return !!e && getComputedStyle(e).display !== 'none'; }, id);
const ids = () => p.evaluate(() => Object.fromEntries(Object.entries(__n).map(([k, v]) => [k, { id: v.id, pubkey: v.pubkey }])));
let n = await ids();
const shot = async f => { if (shots) await p.screenshot({ path: path.join(shots, f) }); };
const shown = s => p.evaluate(q => { const e = document.querySelector(q); return !!e && getComputedStyle(e).display !== 'none'; }, s);

ok(await vis(n.A.id) && await vis(n.B.id), 'the posts are on the page');
await p.evaluate(i => openNoteMenu(i), n.M.id); ok(!(await shown('#note-ctx-report')), "no Report on the owner's own post"); await p.evaluate(() => closeNoteMenu());
await p.evaluate(i => openNoteMenu(i), n.A.id); await p.waitForTimeout(150); ok(await shown('#note-ctx-report'), "Report is in another person's post menu"); await shot('menu.png');
await p.click('#note-ctx-report'); await p.waitForTimeout(450);
ok(await p.isDisabled('#rep-go'), 'Report waits for a reason');
await p.click('[data-why="spam"]'); ok(await p.isEnabled('#rep-go'), 'a reason picked lets it go'); await shot('sheet.png');
await p.click('#rep-go'); await p.waitForTimeout(900);
let r = sent.filter(e => e.kind === 1984);
ok(r.length >= 1 && JSON.stringify(r[0].tags) === JSON.stringify([['e', n.A.id, 'spam'], ['p', n.A.pubkey, 'spam']]), 'the relay got a kind 1984 report with the post, the account and the reason');
ok(await p.evaluate(e => NostrTools.verifyEvent(e), r[0]), 'its signature is right');
ok(!(await vis(n.A.id)), 'the reported post is hidden'); ok(await vis(n.C.id), 'their other post is not');
await p.evaluate(() => { __n.A && document.getElementById('note-' + __n.A.id).remove(); renderNote(__n.A); }); ok(!(await p.evaluate(i => !!document.getElementById('note-' + i), n.A.id)), 'it does not come back when a relay sends it again');

// the KEY says no
sent.length = 0; await p.evaluate(() => { __no = true; }); await p.evaluate(([a, b]) => favReport.send(a, b, 'other', false), [n.B.pubkey, n.B.id]);
ok(!sent.some(e => e.kind === 1984), 'nothing is sent when the KEY does not sign'); ok(/not sent/i.test(await p.textContent('#toast')), 'and the page says so'); ok(!(await vis(n.B.id)), 'the post is hidden all the same');
await p.evaluate(() => { __no = false; });

// account, with mute, names shown as text
await p.evaluate(() => { localStorage.removeItem('hidden_notes_v1'); }); await p.reload(); await p.waitForTimeout(1500); await p.evaluate(() => document.querySelectorAll('[id*=boot],[class*=boot-]').forEach(e => { if (getComputedStyle(e).position === 'fixed') e.style.display = 'none'; })); await setup(); n = await ids(); sent.length = 0;   // the posts are made again, with new ids
ok(await vis(n.B.id) && await vis(n.C.id), 'the posts are on the page again');
await p.evaluate(k => openUserProfilePage(k), n.B.pubkey); await p.waitForTimeout(400); ok(await shown('#upp-more-btn'), 'a profile has the ··· button'); await shot('profile.png');
await p.click('#upp-more-btn'); await p.waitForTimeout(400); await shot('profile-menu.png');
ok(!(await p.evaluate(() => !!document.querySelector('#dmx-sheet b'))), 'a name with markup in it is shown as text');
await p.click('[data-pm="report"]'); await p.waitForTimeout(700); await p.click('[data-why="impersonation"]'); await p.click('.rep-mute'); await shot('account.png');
await p.click('#rep-go'); await p.waitForTimeout(1200);
r = sent.filter(e => e.kind === 1984); ok(r.length && JSON.stringify(r[0].tags) === JSON.stringify([['p', n.B.pubkey, 'impersonation']]), 'an account report names the account only');
ok(sent.some(e => e.kind === 10000 && e.tags.some(t => t[1] === n.B.pubkey)), 'and the mute list was sent'); ok(!(await vis(n.B.id)), 'their post in the feed is gone');
await p.evaluate(k => openUserProfilePage(k), n.M.pubkey); ok(!(await shown('#upp-more-btn')), "not on the owner's own profile");

// mute: what is on screen, and threads
await p.evaluate(k => muteSet(k, true), n.A.pubkey); await p.waitForTimeout(300); ok(!(await vis(n.A.id)) && !(await vis(n.C.id)), 'mute hides the posts already on screen');
const th = () => p.evaluate(() => { const c = document.getElementById('thread-replies'); c.innerHTML = ''; renderThreadTree(__n.B.id, [__n.R1, __n.R2], c, 0); return [__n.R1, __n.R2].map(e => { const x = c.querySelector('[data-note-id="' + e.id + '"]'); return !!x && !x.closest('.fav-hid'); }); });
ok(JSON.stringify(await th()) === '[false,true]', "a muted person's reply is hidden in a thread, others stay");
await p.evaluate(k => muteSet(k, false), n.A.pubkey); await p.waitForTimeout(300);
ok(await vis(n.C.id), 'unmute brings the posts back'); ok(JSON.stringify(await th()) === '[true,true]', 'and the reply');
ok(!errs.length, 'no page errors' + (errs.length ? ': ' + errs.join(' | ') : ''));
await br.close(); srv.close(); console.log(bad ? bad + ' FAILED' : 'all passed'); process.exit(bad ? 1 : 0);
