// Run: node extension/tests/link_test.mjs [--write]
// The browser link (docs/BROWSER_LINK.md): both ends in one process, no network.
// --write makes extension/link_vectors.json again; without it the file is checked.
import fs from 'node:fs';
const here = new URL('.', import.meta.url).pathname, ext = here + '../favilla-login/';
// the two files are plain browser scripts: run them here as a browser would
for (const f of ['nostr.js', 'link.js']) (0, eval)(fs.readFileSync(ext + f, 'utf8'));
const N = globalThis.FavillaNostr, L = globalThis.FavillaLink;
let fails = 0; const ok = (c, m) => { console.log((c ? 'ok:   ' : 'FAIL: ') + m); if (!c) fails++; };
const throws = (f, re) => { try { f(); return false; } catch (e) { return re ? re.test(e.message) : true; } };
const sk = n => { const b = new Uint8Array(32); b[31] = n; return b; };
const T = 1798000000, RELAYS = ['nos.lol', 'relay.damus.io'];
const bsk = sk(1), esk = sk(2), psk = sk(3), aux = new Uint8Array(32), nonce = new Uint8Array(32).fill(7);
const B = N.getPublicKey(bsk), E = N.getPublicKey(esk), P = N.getPublicKey(psk);
const mk = (o = {}) => L.makeQr({ op: 1, bsk, esk, now: T, relays: RELAYS, name: 'Chrome on Windows', site: 'eessplatform.eess.gov.au', user: 'accounts@example.com', aux, ...o });

// the QR
const q = mk();
ok(q.uri.startsWith('favilla:link?v=1&o=1&b=') && q.uri.length < 420, 'a QR is made and stays under 420 characters (' + q.uri.length + ')');
const f = L.readQr(q.uri, T + 5);
ok(f.b === B && f.e === E && f.op === 1 && f.site === 'eessplatform.eess.gov.au' && f.user === 'accounts@example.com' && f.name === 'Chrome on Windows' && f.relays.join() === RELAYS.join(), 'the phone reads back every field');
ok(throws(() => L.readQr(q.uri, T + 121), /expired/), 'a QR older than 2 minutes is refused');
ok(throws(() => L.readQr(q.uri, T - 31), /future/) && L.readQr(q.uri, T - 30), 'a QR more than 30 s ahead of the phone is refused');
const swap = (uri, k, v) => uri.replace(new RegExp('([?&])' + k + '=[^&]*'), '$1' + k + '=' + v);
ok(throws(() => L.readQr(swap(q.uri, 's', 'evil.example'), T), /signature/), 'a changed site breaks the signature');
ok(throws(() => L.readQr(swap(q.uri, 'u', 'someone'), T), /signature/), 'a changed username breaks the signature');
ok(throws(() => L.readQr(swap(q.uri, 'o', '3'), T), /signature/), 'a sign-up QR cannot be turned into a fill QR');
ok(throws(() => L.readQr(swap(q.uri, 'r', 'evil.example'), T), /signature/), 'changed relays break the signature');
ok(throws(() => L.readQr(swap(q.uri, 't', String(T + 60)), T + 60), /signature/), 'a changed time breaks the signature');
ok(throws(() => L.readQr(swap(q.uri, 'e', L.b64u(N.hexToBytes(P))), T), /signature/), 'a swapped session key breaks the signature');
const other = L.makeQr({ op: 1, bsk: sk(9), esk, now: T, relays: RELAYS, site: 'eessplatform.eess.gov.au', user: '', aux });
ok(L.readQr(other.uri, T).b !== B, 'another browser\'s QR reads as another browser key (the phone asks to pair)');
ok(throws(() => L.readQr(q.uri + '&s=evil.example', T), /twice/), 'a field given twice is refused');
ok(throws(() => L.readQr(q.uri + '&x=1', T), /unknown/), 'an unknown field is refused');
ok(throws(() => L.readQr(swap(q.uri, 'v', '2'), T), /version/), 'another version is refused');
ok(throws(() => L.readQr('favilla:login?v=1&s=a', T)) && throws(() => L.readQr('', T)) && throws(() => L.readQr(q.uri + 'x'.repeat(1000), T)), 'other QR kinds, nothing, and over-long text are refused');
ok(throws(() => mk({ site: 'caf\u00e9.example' })) && throws(() => mk({ site: '   ' })) && throws(() => mk({ relays: [] })) && throws(() => mk({ relays: ['wss://nos.lol'] })) && throws(() => mk({ op: 4 })) && throws(() => mk({ user: 'x'.repeat(101) })), 'the extension refuses to make a QR with bad fields');
ok(L.readQr(mk({ user: '', name: '' }).uri, T).user === '', 'a QR with no username or browser name reads');
ok(L.readQr(mk({ site: 'a b&c=d?e', user: 'x&y=z%' }).uri, T).site === 'a b&c=d?e', 'odd characters in the site and username survive');

// the code
const c = L.code(B, E, P);
ok(/^\d{6}$/.test(c) && c === L.code(B, E, P) && c !== L.code(B, E, N.getPublicKey(sk(4))) && c !== L.code(N.getPublicKey(sk(9)), E, P), 'the six digits depend on all three keys');

// messages
const hello = L.seal(psk, E, { t: 'hello', v: 1, n: 'iPhone' }, T + 3, nonce);
ok(L.open(esk, hello).body.n === 'iPhone' && L.open(esk, hello).from === P, 'the browser opens the phone\'s hello');
ok(throws(() => L.open(sk(5), hello)), 'another session cannot open it');
ok(throws(() => L.open(esk, { ...hello, content: hello.content.slice(0, -4) + 'AAAA' })), 'a changed message is refused');
ok(throws(() => L.open(esk, { ...hello, kind: 1 })) && throws(() => L.open(esk, { ...hello, tags: [['p', E], ['p', P]] })), 'another kind or extra tags are refused');
ok(throws(() => L.open(esk, L.seal(psk, E, [1, 2], T))) && throws(() => L.open(esk, L.seal(psk, E, { x: 1 }, T))), 'a body that is not a message is refused');

// one whole session, the phone's side played here
const run = (steps, at = T + 10) => { const s = L.session(esk, f); return { s, out: steps.map(ev => s.feed(ev, at)) }; };
const result = L.seal(psk, E, { t: 'result', ok: true, p: 'Corr3ct-Horse!battery' }, T + 20, nonce);
let r = run([hello, result]);
ok(r.out[0].show === 'code' && r.out[0].code === c && r.out[0].name === 'iPhone', 'after hello the browser shows the same six digits as the phone');
ok(r.out[1].fill.password === 'Corr3ct-Horse!battery' && r.out[1].fill.user === 'accounts@example.com', 'the result gives the password and the username from the QR');
const done = r.s.done(2, T + 21);
ok(L.open(psk, done).body.t === 'done' && L.open(psk, done).body.filled === 2, 'the phone can read the browser\'s "done"');
ok(run([result]).out[0] === null, 'a result with no hello first is ignored');
const evil = sk(6), eh = L.seal(evil, E, { t: 'hello', v: 1 }, T + 4), er = L.seal(evil, E, { t: 'result', ok: true, p: 'attacker' }, T + 5);
r = run([hello, er, result]);
ok(r.out[1] === null && r.out[2].fill.password === 'Corr3ct-Horse!battery', 'a result from a key that did not say hello is ignored');
r = run([hello, eh, er]);
ok(r.out[1] === null && r.out[2] === null && r.s.phone() === P, 'a second hello cannot take the session over');
r = run([hello, result, result]);
ok(r.out[2] === null, 'a session takes one result only');
ok(run([hello, result], T + 301).out.every(x => x === null), 'nothing is taken after 5 minutes');
ok(run([L.seal(psk, E, { t: 'hello', v: 1 }, T - 120)]).out[0] === null, 'a message dated before the QR is ignored');
ok(run([hello, L.seal(psk, E, { t: 'result', ok: false, why: 'declined' }, T + 9)]).out[1].failed === 'declined', 'a refusal on the KEY reaches the browser');
ok(run([hello, L.seal(psk, E, { t: 'result', ok: false, why: '<b>x</b>' }, T + 9)]).out[1].failed === 'error', 'an unknown reason becomes a plain error');
ok(run([hello, L.seal(psk, E, { t: 'result', ok: true, p: '' }, T + 9)]).out[1].failed === 'error' && run([hello, L.seal(psk, E, { t: 'result', ok: true, p: 'x'.repeat(201) }, T + 9)]).out[1].failed === 'error', 'an empty or over-long password is refused');
ok(run([hello, L.seal(psk, E, { t: 'result', ok: true, p: 'pw', u: 'other@example.com' }, T + 9)]).out[1].fill.user === 'other@example.com', 'the phone may name the username (a fill of a saved login)');
r = run([hello, L.seal(psk, E, { t: 'result', ok: true, p: 'new-one', c: 'old-one' }, T + 9)]);
ok(r.out[1].fill.current === 'old-one' && r.out[1].fill.password === 'new-one' && run([hello, result]).out[1].fill.current === undefined, 'a change of password carries the current one too, and only then');
ok(run([hello, L.seal(psk, E, { t: 'result', ok: true, p: 'x', c: '' }, T + 9)]).out[1].failed === 'error', 'an empty current password is refused');
ok(run([L.seal(psk, E, { t: 'hello', v: 2 }, T + 3)]).out[0] === null && run([L.seal(psk, E, { t: 'hello', v: 1, n: 'x'.repeat(41) }, T + 3)]).out[0] === null, 'a hello of another version or with an over-long name is ignored');
const s0 = L.session(esk, f), fl = s0.filter();
ok(fl.kinds[0] === 28333 && fl['#p'][0] === E && fl.since === T - 60, 'the browser listens only for its own session');

// vectors for the apps
const key = N.nip44.v2.utils.getConversationKey(psk, E), plain = JSON.stringify({ t: 'hello', v: 1, n: 'iPhone' });
const vec = { note: 'Browser link test vectors (docs/BROWSER_LINK.md). Made by extension/tests/link_test.mjs --write. Never change them to fit an app.',
  keys: { browser_sk: N.bytesToHex(bsk), browser_pk: B, session_sk: N.bytesToHex(esk), session_pk: E, phone_sk: N.bytesToHex(psk), phone_pk: P },
  qr: { uri: q.uri, now: T, fields: f, digest: N.bytesToHex(N.sha256(new TextEncoder().encode(['favilla-link-1', f.op, f.b, f.e, f.t, f.relays.join(','), f.name, f.site, f.user].join('\n')))), sign_aux: N.bytesToHex(aux) },
  qr_refused: [['expired', q.uri, T + 121], ['changed site', swap(q.uri, 's', 'evil.example'), T], ['changed op', swap(q.uri, 'o', '3'), T], ['field twice', q.uri + '&s=evil.example', T], ['unknown field', q.uri + '&x=1', T]],
  code: c,
  hello: { conversation_key: N.bytesToHex(key), nonce: N.bytesToHex(nonce), plaintext: plain, content: N.nip44.v2.encrypt(plain, key, nonce), created_at: T + 3, event_id: hello.id, event: hello },
  result: { plaintext: JSON.stringify({ t: 'result', ok: true, p: 'Corr3ct-Horse!battery' }), event: result },
  done: { plaintext: JSON.stringify({ t: 'done', filled: 2 }), event: done } };
ok(vec.hello.content === hello.content, 'the hello vector\'s content is the event\'s content');
const path = here + '../link_vectors.json';
if (process.argv.includes('--write')) { fs.writeFileSync(path, JSON.stringify(vec, null, 1) + '\n'); console.log('wrote link_vectors.json'); }
else {
  const v = JSON.parse(fs.readFileSync(path, 'utf8'));
  ok(v.qr.uri === q.uri && v.code === c && v.hello.content === hello.content && v.hello.event_id === hello.id && v.qr.digest === vec.qr.digest, 'this code still makes the kept vectors byte for byte');
  ok(L.readQr(v.qr.uri, v.qr.now).site === f.site && L.open(esk, v.hello.event).body.n === 'iPhone' && L.open(esk, v.result.event).body.p === 'Corr3ct-Horse!battery' && L.open(psk, v.done.event).body.filled === 2, 'the kept vectors open');
  const web = 'https://favillakey.io/link/#' + v.qr.uri.slice(13);
  ok(JSON.stringify(L.readQr(web, v.qr.now)) === JSON.stringify(L.readQr(v.qr.uri, v.qr.now)), 'the camera form reads to the same fields');
  ok(['http://favillakey.io/link/#', 'https://www.favillakey.io/link/#', 'https://favillakey.io.evil.example/link/#', 'https://favillakey.io/link/?', 'https://favillakey.io/link#', ' https://favillakey.io/link/#'].every(p => throws(() => L.readQr(p + v.qr.uri.slice(13), v.qr.now))), 'and no other address does');
  ok(v.qr_refused.every(([, uri, now]) => uri.indexOf('favilla:link?') !== 0 || throws(() => L.readQr('https://favillakey.io/link/#' + uri.slice(13), now))), 'every kept bad QR is refused in the camera form too');
  ok(v.qr_refused.every(([, uri, now]) => throws(() => L.readQr(uri, now))), 'every kept bad QR is refused');
}
console.log(fails ? `\n${fails} FAILED` : '\nall passed'); process.exit(fails ? 1 : 0);
