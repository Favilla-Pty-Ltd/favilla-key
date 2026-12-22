// Run: node extension/tests/link_pages_test.mjs [--write]
// Op 4 of the browser link, one scan for several pages (docs/BROWSER_LINK.md, "Page by page").
// --write makes extension/link_pages_vectors.json again; without it the file is checked.
import fs from 'node:fs';
const here = new URL('.', import.meta.url).pathname, ext = here + '../favilla-login/';
for (const f of ['nostr.js', 'link.js']) (0, eval)(fs.readFileSync(ext + f, 'utf8'));
const N = globalThis.FavillaNostr, L = globalThis.FavillaLink;
let fails = 0; const ok = (c, m) => { console.log((c ? 'ok:   ' : 'FAIL: ') + m); if (!c) fails++; };
const throws = f => { try { f(); return false; } catch { return true; } };
const sk = n => { const b = new Uint8Array(32); b[31] = n; return b; };
const T = 1798000000, bsk = sk(1), esk = sk(2), psk = sk(3), E = N.getPublicKey(esk), P = N.getPublicKey(psk);
const nonce = n => new Uint8Array(32).fill(n), q = L.makeQr({ op: 4, bsk, esk, now: T, relays: ['nos.lol', 'relay.damus.io'], name: 'Chrome on Windows', site: 'shop.example', user: '', aux: new Uint8Array(32) });
const fields = L.readQr(q.uri, T + 5); ok(fields.op === 4 && fields.site === 'shop.example', 'an op 4 QR reads');
const phone = (body, at = T + 10, n) => L.seal(psk, E, body, at, n), hello = phone({ t: 'hello', v: 1, n: 'iPhone' }, T + 3, nonce(1));
const fresh = () => { const s = L.pages(esk, fields); s.feed(hello, T + 4); return s; }, read = ev => L.open(psk, ev).body;

{ // the whole of a three-page sign-in
  const s = L.pages(esk, fields); ok(s.ask('user', '', T + 2) === null, 'nothing is asked before the hello');
  ok(s.feed(hello, T + 4).code === L.code(fields.b, E, P), 'the hello gives the six digits');
  let a = read(s.ask('user', '', T + 5)); ok(a.t === 'ask' && a.i === 1 && a.w === 'user' && !('u' in a), 'page one asks for the username');
  ok(s.ask('login', '', T + 5) === null, 'one ask at a time');
  let r = s.feed(phone({ t: 'got', i: 1, ok: true, u: 'me@example.com' }), T + 10); ok(r.fill.user === 'me@example.com' && r.fill.password === undefined, 'and gets only the username');
  ok(read(s.done(1, 1, T + 11)).filled === 1, 'the phone hears it was filled');
  a = read(s.ask('login', 'me@example.com', T + 30)); ok(a.i === 2 && a.u === 'me@example.com', 'page two asks for the login, with the username it shows');
  r = s.feed(phone({ t: 'got', i: 2, ok: true, p: 'Corr3ct-Horse!battery' }), T + 40); ok(r.fill.password === 'Corr3ct-Horse!battery', 'and gets the password');
  s.ask('code', '', T + 50); r = s.feed(phone({ t: 'got', i: 3, ok: true, o: '492039' }), T + 60); ok(r.fill.code === '492039', 'page three gets the code');
  ok(read(s.end(T + 61)).t === 'end' && s.ask('user', '', T + 62) === null && s.feed(phone({ t: 'got', i: 3, ok: true, o: '492039' }), T + 62) === null, 'after end nothing is asked or taken');
}
{ // what is not taken
  let s = fresh(); s.ask('user', '', T + 5);
  ok(s.feed(phone({ t: 'got', i: 1, ok: true, u: 'me', p: 'secret' }), T + 9).failed === 'error', 'a password on a username page is refused');
  s = fresh(); s.ask('login', '', T + 5);
  ok(s.feed(phone({ t: 'got', i: 2, ok: true, p: 'x' }), T + 9) === null && s.feed(phone({ t: 'got', i: 0, ok: true, p: 'x' }), T + 9) === null, 'an answer to another ask is ignored');
  ok(s.feed(L.seal(sk(8), E, { t: 'got', i: 1, ok: true, p: 'x' }, T + 9), T + 9) === null, 'an answer from another key is ignored');
  ok(s.feed(phone({ t: 'got', i: 1, ok: true, p: 'x'.repeat(201) }), T + 9).failed === 'error', 'an over-long password is refused');
  ok(s.feed(phone({ t: 'got', i: 1, ok: true, p: 'x' }), T + 9) === null, 'and the ask is closed by it');
  s = fresh(); s.ask('code', '', T + 5); ok(s.feed(phone({ t: 'got', i: 1, ok: true, o: '12a456' }), T + 9).failed === 'error', 'a code is 6 to 8 digits');
  s = fresh(); s.ask('login', '', T + 5); ok(s.feed(phone({ t: 'got', i: 1, ok: false, why: 'no-login' }), T + 9).failed === 'no-login' && read(s.ask('new', 'me@example.com', T + 20)).w === 'new', 'a refusal leaves the session open for the next ask');
  s = fresh(); ok(s.ask('new', '', T + 5) === null && s.ask('other', '', T + 5) === null, 'a new login needs a username; an unknown ask is not made');
  s = fresh(); let n = 0; for (let i = 0; i < 12; i++) if (s.ask('user', '', T + 5)) { n++; s.feed(phone({ t: 'got', i: n, ok: false, why: 'timeout' }), T + 6); } ok(n === L.MAX_ASKS, 'at most 8 asks in a session');
  s = fresh(); ok(s.ask('user', '', T + 301) === null && s.expired(T + 301), 'nothing after 5 minutes');
  s = fresh(); ok(s.feed(phone({ t: 'end' }), T + 9).ended && s.over(), 'the phone can end it');
}
const at = (o, t, n) => L.seal(esk, P, o, t, nonce(n));
const step = (dir, body, t, n) => { const ev = dir === 'browser' ? at(body, t, n) : phone(body, t, nonce(n)); return { from: dir, plaintext: JSON.stringify(body), nonce: N.bytesToHex(nonce(n)), created_at: t, content: ev.content, event_id: ev.id, event: ev }; };
const vec = { about: 'Op 4, page by page. Fixed keys for tests only. Every step in order.', keys: { browser: N.bytesToHex(bsk), session: N.bytesToHex(esk), phone: N.bytesToHex(psk) }, qr: { uri: q.uri, now: T + 5 }, code: L.code(fields.b, E, P),
  steps: [step('phone', { t: 'hello', v: 1, n: 'iPhone' }, T + 3, 1), step('browser', { t: 'ask', i: 1, w: 'user' }, T + 4, 2), step('phone', { t: 'got', i: 1, ok: true, u: 'me@example.com' }, T + 12, 3), step('browser', { t: 'done', i: 1, filled: 1 }, T + 13, 4),
    step('browser', { t: 'ask', i: 2, w: 'login', u: 'me@example.com' }, T + 20, 5), step('phone', { t: 'got', i: 2, ok: true, p: 'Corr3ct-Horse!battery' }, T + 26, 6), step('browser', { t: 'done', i: 2, filled: 1 }, T + 27, 7),
    step('browser', { t: 'ask', i: 3, w: 'code' }, T + 33, 8), step('phone', { t: 'got', i: 3, ok: false, why: 'no-login' }, T + 40, 9), step('browser', { t: 'end' }, T + 41, 10)] };
const path = here + '../link_pages_vectors.json';
if (process.argv.includes('--write')) { fs.writeFileSync(path, JSON.stringify(vec, null, 1) + '\n'); console.log('wrote link_pages_vectors.json'); }
else {
  const strip = v => JSON.stringify({ ...v, steps: v.steps.map(({ event, ...x }) => x) });   // the event signature has fresh randomness; its id and content do not
  const v = JSON.parse(fs.readFileSync(path, 'utf8')); ok(strip(v) === strip(vec), 'this code still makes the kept vectors');
  ok(v.steps.every(s => JSON.stringify(L.open(s.from === 'phone' ? esk : psk, s.event).body) === s.plaintext), 'every kept step opens');
}
console.log(fails ? `\n${fails} FAILED` : '\nall passed'); process.exit(fails ? 1 : 0);
