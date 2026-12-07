// Vectors for the vault's Nostr link (docs/PQSB_SPLIT.md 4.7), made with the library the vault page uses
// (nostr-tools 2.26.0, @noble/curves), so another implementation (the app) can be held to the page byte for byte.
// Every key here is a TEST key made for this file: never use one for anything else.
//   node make_link_vectors.js            writes ../link_vectors.json
//   node make_link_vectors.js check      checks the file against the library again
const fs = require('fs'); const crypto = require('crypto');
const NT = require('./libs/node_modules/nostr-tools'); const { schnorr } = require('./libs/node_modules/@noble/curves/secp256k1.js');
const C = require('./core_node.js'); const V = require('../vectors.json');
const hex = b => Buffer.from(b).toString('hex'), unhex = h => Uint8Array.from(Buffer.from(h, 'hex'));
const det = label => unhex(crypto.createHash('sha256').update('favilla vault link test ' + label).digest('hex'));   // fixed test keys
const OUT = __dirname + '/../link_vectors.json';

function make() {
  const phoneSk = det('phone'), pcSk = det('computer'), strangerSk = det('stranger');
  const phonePub = NT.getPublicKey(phoneSk), pcPub = NT.getPublicKey(pcSk), strangerPub = NT.getPublicKey(strangerSk);
  const v = { note: 'Test keys only. Made by harness/pqsb_split/web/make_link_vectors.js from nostr-tools 2.26.0 (the vault page).', keys: {
    phone: { sk: hex(phoneSk), pk: phonePub, npub: NT.nip19.npubEncode(phonePub) }, computer: { sk: hex(pcSk), pk: pcPub, npub: NT.nip19.npubEncode(pcPub) },
    stranger: { sk: hex(strangerSk), pk: strangerPub } } };
  // 1. BIP-340 signatures with a fixed aux (sign must give exactly this; verify must accept it, and refuse a changed one)
  v.bip340 = [0, 1, 2].map(i => { const sk = det('sig ' + i), msg = det('msg ' + i), aux = i === 0 ? new Uint8Array(32) : det('aux ' + i);
    return { sk: hex(sk), pk: hex(schnorr.getPublicKey(sk)), msg: hex(msg), aux: hex(aux), sig: hex(schnorr.sign(msg, sk, aux)) }; });
  // 2. NIP-44 v2 with a fixed nonce: the conversation key, and the payload for the messages the link sends
  const ck = NT.nip44.v2.utils.getConversationKey(phoneSk, pcPub);
  const job = C.jobBytes(C.unhex(V.fvpl_hex), C.makeSpend(C.parseLock(C.unhex(V.fvpl_hex)), C.unhex(V.funding.txid_internal_hex), V.funding.vout, V.funding.amount, V.outputs.map(o => [o.value, C.unhex(o.spk_hex)])));
  const sp = C.readJob(job).sp; sp.seq = V.sequence; sp.locktime = V.locktime;
  const answer = C.answerBytes(sp, V.solution.map(x => [x.entry, x.sign]));
  const msgs = { job: { type: 'job', v: 1, id: '0123456789abcdef', job: hex(job) }, status: { type: 'status', v: 1, id: '0123456789abcdef', text: '1.2 billion tries, 0.85 billion a second on the graphics card.' },
    answer: { type: 'answer', v: 1, id: '0123456789abcdef', ans: hex(answer) }, error: { type: 'error', v: 1, id: '0123456789abcdef', text: 'The search was stopped on the computer.' } };
  v.nip44 = { conversation_key_phone_computer: hex(ck), conversation_key_computer_phone: hex(NT.nip44.v2.utils.getConversationKey(pcSk, phonePub)),
    payloads: Object.entries(msgs).map(([k, m], i) => { const nonce = det('nonce ' + i), pt = JSON.stringify(m); return { name: k, plaintext: pt, nonce: hex(nonce), payload: NT.nip44.v2.encrypt(pt, ck, nonce) }; }) };
  // 3. Gift wraps (made once, frozen): what each side must take or refuse
  const wrap = (sk, to, m, kind = 8333) => NT.nip59.wrapEvent({ kind, content: JSON.stringify(m), tags: [['t', 'favilla-vault-search']] }, sk, to);
  const badSeal = (() => { const w = wrap(pcSk, phonePub, msgs.answer); const seal = JSON.parse(NT.nip44.v2.decrypt(w.content, NT.nip44.v2.utils.getConversationKey(phoneSk, w.pubkey)));
    seal.sig = seal.sig.slice(0, -2) + (seal.sig.slice(-2) === '00' ? '01' : '00');                       // the seal's signature broken
    const rk = det('wrap key bad seal'); return NT.finalizeEvent({ kind: 1059, content: NT.nip44.v2.encrypt(JSON.stringify(seal), NT.nip44.v2.utils.getConversationKey(rk, phonePub)), created_at: w.created_at, tags: [['p', phonePub]] }, rk); })();
  const forgedRumor = (() => {                                                                             // a stranger's seal around a rumor naming the computer
    const rumor = { kind: 8333, content: JSON.stringify(msgs.answer), tags: [], created_at: 1765000000, pubkey: pcPub }; rumor.id = NT.getEventHash(rumor);
    const seal = NT.finalizeEvent({ kind: 13, content: NT.nip44.v2.encrypt(JSON.stringify(rumor), NT.nip44.v2.utils.getConversationKey(strangerSk, phonePub)), created_at: 1765000000, tags: [] }, strangerSk);
    const rk = det('wrap key forged'); return NT.finalizeEvent({ kind: 1059, content: NT.nip44.v2.encrypt(JSON.stringify(seal), NT.nip44.v2.utils.getConversationKey(rk, phonePub)), created_at: 1765000000, tags: [['p', phonePub]] }, rk); })();
  v.gift_wraps = [
    { name: 'job, phone to computer', recipient: 'computer', event: wrap(phoneSk, pcPub, msgs.job), take: true, sender: phonePub, rumor_kind: 8333, content: JSON.stringify(msgs.job) },
    { name: 'answer, computer to phone', recipient: 'phone', event: wrap(pcSk, phonePub, msgs.answer), take: true, sender: pcPub, rumor_kind: 8333, content: JSON.stringify(msgs.answer) },
    { name: 'status, computer to phone', recipient: 'phone', event: wrap(pcSk, phonePub, msgs.status), take: true, sender: pcPub, rumor_kind: 8333, content: JSON.stringify(msgs.status) },
    { name: "a stranger's answer (well formed: the phone must ignore it, it is not from the linked computer)", recipient: 'phone', event: wrap(strangerSk, phonePub, msgs.answer), take: false, sender: strangerPub, why: 'sender is not the linked computer' },
    { name: 'an answer for another job id (ignore)', recipient: 'phone', event: wrap(pcSk, phonePub, { ...msgs.answer, id: 'fedcba9876543210' }), take: false, sender: pcPub, why: 'id is not the pending job' },
    { name: 'a seal with a broken signature (refuse)', recipient: 'phone', event: badSeal, take: false, why: 'seal signature invalid' },
    { name: "a rumor naming the computer inside a stranger's seal (refuse)", recipient: 'phone', event: forgedRumor, take: false, why: 'rumor pubkey differs from seal pubkey' },
    { name: 'another rumor kind (ignore)', recipient: 'phone', event: wrap(pcSk, phonePub, msgs.answer, 14), take: false, sender: pcPub, why: 'rumor kind is not 8333' } ];
  v.rules = { pending_job_id: '0123456789abcdef', linked_computer: pcPub,
    phone_takes: 'a kind 1059 wrap p-tagged to the phone; the seal (kind 13) verifies; rumor.pubkey == seal.pubkey == the linked computer; rumor.kind == 8333; message id == the pending job id; then type status / error / answer',
    answer_check: 'the answer (FVSR hex in ans) still goes through the same check as a scanned one (checkSearchAnswer / VaultSpend.taking(searchAnswer:)); the vector answer is the vectors.json solution and makes vectors.json fvps_hex' };
  return v;
}
function check(v) {
  let bad = 0; const ok = (c, m) => { console.log((c ? '  ok   ' : '  FAIL ') + m); if (!c) bad++; };
  for (const s of v.bip340) { ok(hex(schnorr.sign(unhex(s.msg), unhex(s.sk), unhex(s.aux))) === s.sig && schnorr.verify(unhex(s.sig), unhex(s.msg), unhex(s.pk)), 'BIP-340 ' + s.sig.slice(0, 12)); }
  const ck = unhex(v.nip44.conversation_key_phone_computer);
  ok(hex(NT.nip44.v2.utils.getConversationKey(unhex(v.keys.computer.sk), v.keys.phone.pk)) === v.nip44.conversation_key_phone_computer, 'NIP-44 conversation key is the same from both sides');
  for (const p of v.nip44.payloads) ok(NT.nip44.v2.encrypt(p.plaintext, ck, unhex(p.nonce)) === p.payload && NT.nip44.v2.decrypt(p.payload, ck) === p.plaintext, `NIP-44 ${p.name} (${p.plaintext.length} characters)`);
  for (const g of v.gift_wraps) {
    const sk = unhex(v.keys[g.recipient].sk); let r = null, err = '';
    try { r = NT.nip59.unwrapEvent(g.event, sk); } catch (e) { err = e.message; }
    const takes = !!r && r.kind === 8333 && r.pubkey === (g.recipient === 'phone' ? v.keys.computer.pk : v.keys.phone.pk) && (g.recipient === 'computer' || JSON.parse(r.content).id === v.rules.pending_job_id);
    ok(takes === g.take && (!g.take || r.content === g.content), g.name + (err ? ' (' + err.slice(0, 40) + ')' : ''));
  }
  const ans = JSON.parse(v.nip44.payloads.find(p => p.name === 'answer').plaintext).ans;
  const L = C.parseLock(C.unhex(V.fvpl_hex)), sp = C.makeSpend(L, C.unhex(V.funding.txid_internal_hex), V.funding.vout, V.funding.amount, V.outputs.map(o => [o.value, C.unhex(o.spk_hex)]));
  const a = C.checkSearchAnswer(sp, C.unhex(ans)); sp.seq = a.seq; sp.locktime = a.lt;
  ok(C.hex(C.request(sp, a.sol, C.unhex(V.funding.tx_hex))) === V.fvps_hex, "the answer's FVSR makes the vectors' FVPS v2 byte for byte");
  console.log(bad ? bad + ' FAILED' : 'LINK VECTORS PASSED'); return bad;
}
if (process.argv[2] === 'check') process.exit(check(JSON.parse(fs.readFileSync(OUT))) ? 1 : 0);
const v = make(); fs.writeFileSync(OUT, JSON.stringify(v, null, 1) + '\n'); console.log('wrote', OUT); process.exit(check(v) ? 1 : 0);
