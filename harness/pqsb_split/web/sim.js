/* ---- The simulated KEY (7 Dec 2026): a second phone standing in for the Favilla KEY, to try the quantum vault
   with throwaway money. The vault code is the KEY's own (g0/src/pqv.c, unchanged, built for the browser:
   ../sim), so the same words make the same vaults as a KEY. A browser is NOT a signer: the words sit in this
   browser's storage. The page's parts used here: el, card, btn, link, animate, openScanner, readTx, parseLock. */
const SIMKEY = 'favilla-vault-sim-v1', SIM_WORDS = '/*WORDS*/'.split(' '), SIM_WASM = '/*WASM*/', SIM_LEVELS = [80, 88];
let sim = { words: '', recs: {}, ap2: {} }, simX = null, simView = { at: 'menu' };
try { const s = JSON.parse(localStorage.getItem(SIMKEY) || 'null'); if (s && typeof s === 'object') sim = { ...sim, ...s }; } catch (e) {}
const simSave = () => { try { localStorage.setItem(SIMKEY, JSON.stringify(sim)); } catch (e) {} };
const simIo = () => new Uint8Array(simX.memory.buffer, simX.sim_io(), 8192);
async function simLoad() {
  if (!simX) { const b = Uint8Array.from(atob(SIM_WASM), c => c.charCodeAt(0)); simX = (await WebAssembly.instantiate(b, {})).instance.exports; }
  if (sim.words && !simX._seeded) { const w = new TextEncoder().encode(sim.words); simIo().set(w); simX.sim_seed(w.length); simX._seeded = true; }
  return simX;
}
/* BIP-39: words from entropy, and a typed phrase checked (every word on the list, 12 or 24, the checksum) */
function simWordsFrom(ent) {
  const h = sha256(ent); let bits = ''; for (const b of ent) bits += b.toString(2).padStart(8, '0'); bits += h[0].toString(2).padStart(8, '0').slice(0, ent.length / 4);
  const out = []; for (let i = 0; i < bits.length; i += 11) out.push(SIM_WORDS[parseInt(bits.slice(i, i + 11), 2)]); return out.join(' ');
}
function simCheckWords(text) {
  const w = text.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (w.length !== 12 && w.length !== 24) throw new Error('Give 12 or 24 words (' + w.length + ' given)');
  let bits = ''; for (const x of w) { const i = SIM_WORDS.indexOf(x); if (i < 0) throw new Error('"' + x.slice(0, 12) + '" is not one of the 2,048 words'); bits += i.toString(2).padStart(11, '0'); }
  const n = w.length * 11 * 32 / 33, ent = new Uint8Array(n / 8); for (let i = 0; i < ent.length; i++) ent[i] = parseInt(bits.slice(8 * i, 8 * i + 8), 2);
  if (simWordsFrom(ent) !== w.join(' ')) throw new Error('These words do not pass their checksum: one is wrong or out of order');
  return w.join(' ');
}
const simFeeOk = (amount, fee) => fee <= amount && fee <= Math.floor(amount / 2) && fee <= 150 * 1400;   // src/pqv_req.h pqv_fee_ok
const SIM_ERR = { '-1': 'the request is malformed', '-2': 'it is for another vault (other words, number or level)', '-3': 'its outputs or fee are not acceptable', '-4': 'a position does not pass on the public values alone',
  '-5': 'entries repeat, the pins or tags are not met, or it would leave a forger too many arrangements', '-6': 'this vault was opened for another payment', '-7': 'an internal check failed', '-8': 'the payment would be time-locked',
  '-9': 'the spend was found outside the room the search is kept to', '-10': 'the last output is not the number this KEY gave for the approved payment', '-11': 'this payment was not approved first: use Approve a payment' };
/* The request as the KEY's ESP32 checks it (src/pqv_req.h): FVPS v2, the deposit transaction proving the amount. Returns the v1 part. */
function simRequest(b) {
  if (b.length < 96 || new TextDecoder().decode(b.subarray(0, 4)) !== 'FVPS') throw new Error('This is not a vault spend request');
  if (b[4] === 1) throw new Error('This request has no deposit transaction, so the amount is unproven'); if (b[4] !== 2 && b[4] !== 3) throw new Error('Unknown request version');
  const ver = b[4], dv0 = new DataView(b.buffer, b.byteOffset), outs = [];
  let k = 94; const nOut = b[k++]; if (nOut < 1 || nOut > 4) throw new Error('The request is malformed');
  for (let o = 0; o < nOut; o++) { if (b.length < k + 9) throw new Error('The request is malformed'); const v = Number(dv0.getBigUint64(k, true)); k += 8; const sl = b[k++]; if (sl > 34 || b.length < k + sl) throw new Error('The request is malformed'); outs.push([v, hex(b.subarray(k, k + sl))]); k += sl; }
  k += (b[5] & 0x80) ? 19 : 18; if (b.length < k + 2) throw new Error('The request is malformed');
  const tl = b[k] | b[k + 1] << 8; if (!tl || b.length - k - 2 !== tl) throw new Error('The request is malformed');
  const dv = new DataView(b.buffer, b.byteOffset), vout = dv.getUint32(74, true), amount = dv.getBigUint64(78, true);
  let t; try { t = readTx(b.subarray(k + 2)); } catch (e) { throw new Error('The deposit transaction cannot be read'); }
  if (!eq(t.txid, b.subarray(42, 74)) || vout >= t.outs.length) throw new Error('The deposit transaction is not the one the request names');
  const [v, spk] = t.outs[vout];
  if (spk.length !== 34 || spk[0] !== 0 || spk[1] !== 0x20 || !eq(spk.subarray(2), b.subarray(10, 42))) throw new Error('That deposit does not pay this vault');
  if (BigInt(v) !== amount) throw new Error('The deposit is not the amount the request gives');
  const v1 = b.slice(0, k); v1[4] = 1; return { v1, ver, outs, seq: dv.getUint32(86, true), lt: dv.getUint32(90, true), level: b[5], index: dv.getUint32(6, true), program: hex(b.subarray(10, 42)) };
}
function pageSim(m) {
  const head = card(); head.style.textAlign = 'center'; head.append(symbol('big'), el('p', 'strong', 'Signer simulator'), chip('TEST', 'go'));
  m.append(head);
  const out = msg('simMsg');
  if (!sim.words) {
    m.append(card(caps('Throwaway money only'), small('Test money only. Never type the words of a real wallet here.'), help('This phone stands in for a Favilla KEY so you can try a quantum vault. It runs the KEY\'s own vault code, but a browser is not a signer: the words are kept in this browser. Never type the words of a real wallet here.')));
    const ta = el('textarea'); ta.id = 'simWords'; ta.placeholder = '12 or 24 words'; ta.spellcheck = false; ta.autocapitalize = 'none';
    const make = n => { sim.words = simWordsFrom(crypto.getRandomValues(new Uint8Array(n))); sim.recs = {}; sim.ap2 = {}; simSave(); simView = { at: 'words' }; render(); };
    m.append(btn('Make 12 new words', () => make(16), 'simNew12'), link('Make 24 new words', () => make(32), 'simNew24'),
      card(caps('Or restore'), ta, link('Use these words', () => { try { sim.words = simCheckWords(ta.value); sim.recs = {}; sim.ap2 = {}; simSave(); simView = { at: 'menu' }; render(); } catch (e) { setMsg(out, 'bad', e.message); } }, 'simRestore')), out);
    return;
  }
  const v = simView, back = () => { simView = { at: 'menu' }; render(); };
  if (v.at === 'words') {
    const g = el('div', 'card'); g.id = 'simShown'; g.style.cssText = 'display:grid;grid-template-columns:1fr 1fr;gap:6px 14px';
    sim.words.split(' ').forEach((w, i) => { const p = el('p', 'mono', (i + 1) + '. ' + w); p.style.margin = '0'; g.append(p); });
    m.append(card(caps('Your test words'), small('Write them down to keep this test wallet.'), help('Write them down if you want this test wallet back. They make the same vaults on a real KEY.')), g, btn('Done', back, 'simWordsDone')); return;
  }
  if (v.at === 'show') {
    const qr = el('div', 'qr'); qr.id = 'simLockQr'; m.append(qr, out);
    simLoad().then(x => { const n = x.sim_export(v.index, v.level | (v.strong ? 0x100 : 0)); if (n < 0) return setMsg(out, 'bad', 'The vault could not be made (' + n + ').');
      const b = simIo().slice(0, n), L = parseLock(b); animate(qr, b, (L.strong ? 'Strong vault ' : 'Vault ') + v.index + ', level ' + L.bits + (L.strong ? '' : ' ' + lockName(L)), 100);
      const a = el('p', 'mono', L.address); a.id = 'simAddr'; out.before(copyCode(b, 'simLockCopy'), card(caps(`Vault ${v.index} · level ${L.bits} · ${lockName(L)}`), small('Other phone: Add a vault and scan this. Its address:'), help('On the other phone: Add a vault from the KEY, and scan this moving code. Then check its address is this one:'), a));
    }).catch(e => setMsg(out, 'bad', 'The simulator could not start in this browser (' + e.message + ').'));
    m.append(btn('Done', back, 'simShowDone')); return;
  }
  if (v.at === 'pay') {                         // the strong option: the payment, before any search
    const p = v.pay, c = card(caps('Approve a payment'), strong(`FROM STRONG VAULT ${p.index}, LEVEL ${p.level & 0x7f}`), small('HOLDS ' + sats(p.amount) + ' (proven by the deposit)'));
    for (const [val, k] of p.recipients) c.append(small(sats(val) + ' to'), el('p', 'mono', spkToAddr(unhex(k))));
    if (p.change === 1) c.append(small(sats(p.changeAmount) + ' change into strong vault ' + (p.index + 1) + ' (made now)'), el('p', 'mono', spkToAddr(unhex(p.changeSpk))));
    if (p.change === 2) c.append(small(sats(p.changeAmount) + ' change to an ordinary address (not quantum-safe)'), el('p', 'mono', spkToAddr(unhex(p.changeSpk))));
    c.append(small('Fee ' + sats(p.fee)));
    if (p.again) {                             // 13 Dec 2026: a second or third approval, as the KEY: warned, then confirmed
      const lv = p.level & 0x7f;
      m.append(c, card(caps('Vault ' + p.index + ' again'), strong('A different payment for this vault was approved before.'),
        small(`Approving another gives a hacked phone or searching computer a slightly better chance to forge the spend: with 2 approvals level ${lv} acts like ${lv - 1}, with 3 (the most) like about ${lv - 2}.`),
        small('Only go on if you are sure this phone was not compromised. The vault still opens once, for one of the approved payments.')),
        sure('ENTER: approve another', 'Tap again to approve another payment for this vault', () => simApprovePay(p, out), 'simEnterMore'), link('Cancel', back, 'simCancel1'), out); return;
    }
    m.append(c, card(caps('Before the search'), small('Must match the other phone.'), help('A strong vault: the KEY sees the payment before anyone searches. On ENTER it records the approval and gives its number for this exact payment. Later it opens the vault only for this payment, with that number, found inside the room.')),
      btn('ENTER: approve', () => simApprovePay(p, out), 'simEnter1'), link('Cancel', back, 'simCancel1'), out); return;
  }
  if (v.at === 'nonce') {
    const qr = el('div', 'qr'); qr.id = 'simNonceQr'; m.append(qr, card(caps('The KEY\'s number'), small('Other phone: Scan the KEY\'s number.'), help('On the other phone: Scan the KEY\'s number. It carries the KEY\'s number for this payment' + (v.change === 1 ? ' and the new vault the change goes into' : '') + '. Then the search can start.')), btn('Done', back, 'simNonceDone'));
    qr.after(copyCode(v.reply, 'simNonceCopy')); animate(qr, v.reply, 'The KEY\'s number', 100); return;
  }
  if (v.at === 'approve') {
    const s = v.sum, c = card(caps('Sign a vault spend'), strong(`FROM ${v.req.ver === 3 ? 'STRONG ' : ''}VAULT ${v.req.index}, LEVEL ${v.req.level & 0x7f}, ${v.req.level & 0x80 ? 'V2' : 'V1'}`), small('HOLDS ' + sats(s.amount) + ' (proven by the deposit)'));
    if (v.req.ver === 3) c.append(chip('APPROVED BEFORE THE SEARCH', 'ok'));
    for (const o of s.outs) { if (o.spk[0] === 0x6a) c.append(small('The KEY\'s own number (no value)')); else c.append(small(sats(o.value) + ' to'), el('p', 'mono', spkToAddr(o.spk))); }
    c.append(small('Fee ' + sats(s.fee)));
    m.append(c, card(caps('Check before you approve'), small('Must match the other phone. A vault opens once.'), help('The address, amounts and fee must be the ones on the other phone. A vault opens once: after this, it can never sign another payment.')),
      btn('ENTER: open the vault', () => simOpen(v.req, out), 'simEnter'), link('Cancel', back, 'simCancel'), out); return;
  }
  if (v.at === 'answer') {
    const qr = el('div', 'qr'); qr.id = 'simAnsQr'; m.append(qr, card(caps('The answer'), small('Other phone: Scan the KEY\'s answer.'), help('On the other phone: Scan the KEY\'s answer, and hold its camera on this moving code. It sends the payment by itself once the answer passes its checks.')), btn('Done', back, 'simAnsDone'));
    qr.after(copyCode(v.ans, 'simAnsCopy')); animate(qr, v.ans, 'The KEY\'s answer', 100); return;
  }
  // the menu, as on the KEY: Quantum vault > Show a vault, Sign a vault spend
  let index = 0, level = 80, kind = 'Strong';   // 17 Dec 2026 (the owner): strong vaults only on the KEY. Strong is the default here; V2 and V1 stay in the simulator only to test spending a vault made before
  const row = (label, opts, get, set) => { const r = el('div', 'seg'); r.style.marginTop = '8px'; r.style.gridTemplateColumns = 'repeat(' + opts.length + ',1fr)'; for (const o of opts) { const b = el('button', get() === o ? 'on' : '', label + ' ' + o); b.dataset.pick = label + o; b.onclick = () => { set(o); [...r.children].forEach(x => x.className = x === b ? 'on' : ''); }; r.append(b); } return r; };
  const num = el('select'); num.id = 'simIndex'; for (let i = 0; i < 10; i++) { const o = el('option', '', 'Vault ' + i); o.value = i; num.append(o); } num.onchange = () => { index = Number(num.value); };
  m.append(card(caps('Show a vault'), small('A number you have not used, and a level.'), help('Pick a vault number you have not used, and its level. Level 88 is 256 times the search of level 80. Strong is what the KEY makes: a vault that opens only for a payment approved here before the search, and whose change can go into the next strong vault. V2 and V1 are older kinds the KEY no longer makes, here only to try spending one made before.'), num, row('Level', SIM_LEVELS, () => level, x => { level = x; }), row('Lock', ['Strong', 'V2', 'V1'], () => kind, x => { kind = x; }),
      ),
    btn('Show the vault', () => { simView = { at: 'show', index, level: level | (kind === 'V1' ? 0 : 0x80), strong: kind === 'Strong' }; render(); }, 'simShow'),
    alt(btn('Approve a payment (strong vault)', () => openScanner({ title: 'The payment to approve', hint: 'Hold this phone\'s camera on the other phone\'s moving code (Show the payment to the KEY).', done: b => simTakePay(b) }), 'simApprove')),
    alt(btn('Sign a vault spend', () => openScanner({ title: 'The spend request', hint: 'Hold this phone\'s camera on the other phone\'s moving code (For the KEY).', done: b => simTake(b) }), 'simSign')), out,
    link('Show the words', () => { simView = { at: 'words' }; render(); }, 'simShowWords'),
    sure('Forget this test wallet', 'Tap again: the words and the never-twice records are deleted', () => { sim = { words: '', recs: {}, ap2: {} }; simSave(); if (simX) { simX.sim_forget(); simX._seeded = false; } simView = { at: 'menu' }; render(); }, 'simForget'));
}
/* a scanned request: the deposit check, the never-twice record, then the KEY's own check (no openings yet) */
const simIs = (b, tag) => b && b.length > 4 && String.fromCharCode(b[0], b[1], b[2], b[3]) === tag;
async function simTake(b) {
  if (simIs(b, 'FVPN')) return simTakePay(b);        // as on the KEY (11 Dec 2026): one scan, it reads which code it is
  try {
    const req = simRequest(b); if (!SIM_LEVELS.includes(req.level & 0x7f)) throw new Error('Level ' + (req.level & 0x7f) + ' is not made by a KEY');
    const h = hex(sha256(req.v1)), rec = sim.recs[req.program];
    if (rec && rec !== h) throw new Error('This vault was already opened for another payment. A vault opens once (never twice)');
    const x = await simLoad();
    // version 3 is a strong vault's spend (docs/PQSB_SPLIT.md 13): the KEY's code checks the number and the room
    // (the G0's op 5), and the approval record must hold exactly these outputs and this coin. Version 2 is an ordinary vault's.
    const sg = req.ver === 3 ? 0x100 : 0; req.sg = sg;
    simIo().set(req.v1); const n = x.sim_spend(req.index, req.level | sg, req.v1.length, 0);
    if (n < 0) throw new Error('Refused: ' + (SIM_ERR[n] || 'code ' + n));
    if (sg && !(Array.isArray(sim.ap2[req.program]) ? sim.ap2[req.program] : []).includes(hex(simIo().slice(n, n + 32)))) throw new Error('Refused: ' + SIM_ERR[-11]);
    const s = simIo().slice(0, n), dv = new DataView(s.buffer), outs = [];
    for (let o = 0; o < s[16]; o++) { const at = 17 + 43 * o; outs.push({ value: Number(dv.getBigUint64(at, true)), spk: s.slice(at + 9, at + 9 + s[at + 8]) }); }
    if (!simFeeOk(Number(dv.getBigUint64(0, true)), Number(dv.getBigUint64(8, true)))) throw new Error('Fee too high: check the fee (the KEY refuses over half the vault, or over 210,000 sats)');
    closeScanner(); simView = { at: 'approve', req, sum: { amount: Number(dv.getBigUint64(0, true)), fee: Number(dv.getBigUint64(8, true)), outs } }; screen = 'sim'; render();
  } catch (e) { scannerMsg('bad', e.message); }
}
/* ENTER: the record is written first, then the openings are made and shown */
async function simOpen(req, out) {
  try {
    const h = hex(sha256(req.v1)), rec = sim.recs[req.program];
    if (rec && rec !== h) throw new Error('This vault was already opened for another payment');
    sim.recs[req.program] = h; simSave();
    if (JSON.parse(localStorage.getItem(SIMKEY)).recs[req.program] !== h) throw new Error('The record could not be kept, so nothing is shown');
    const x = await simLoad(); simIo().set(req.v1); const n = x.sim_spend(req.index, req.level | (req.sg || 0), req.v1.length, 1);
    if (n < 0) throw new Error('Refused: ' + (SIM_ERR[n] || 'code ' + n));
    simView = { at: 'answer', ans: simIo().slice(0, n) }; simIo().fill(0); render();
  } catch (e) { setMsg(out, 'bad', e.message); }
}

/* A strong vault (docs/PQSB_SPLIT.md 13): a scanned payment (FVPN). The deposit proves the amount (as the KEY's
   ESP32, src/pqv_req.h), then the KEY's own code (sim_approve, the G0's op 3) checks the vault is this wallet's
   strong vault, makes the change vault if asked, and gives the payment's number. Nothing is kept before ENTER. */
async function simTakePay(b) {
  if (simIs(b, 'FVPS')) return simTake(b);
  try {
    const bad = () => { throw new Error('This is not a payment to approve'); };
    if (b.length < 96 || new TextDecoder().decode(b.subarray(0, 4)) !== 'FVPN' || b[4] !== 1 || !(b[5] & 0x80)) bad();
    const dv = new DataView(b.buffer, b.byteOffset), level = b[5], index = dv.getUint32(6, true), program = hex(b.subarray(10, 42));
    const vout = dv.getUint32(74, true), amount = Number(dv.getBigUint64(78, true)); let k = 86;
    if (b[k++] !== 1) bad(); const recipients = [];
    { if (b.length < k + 9) bad(); const val = Number(dv.getBigUint64(k, true)); k += 8; const sl = b[k++]; if (sl > 34 || b.length < k + sl || !val) bad(); recipients.push([val, hex(b.subarray(k, k + sl))]); k += sl; }
    const change = b[k++]; let changeAmount = 0, changeSpk = null; if (change > 2) bad();
    if (change) { if (b.length < k + 8) bad(); changeAmount = Number(dv.getBigUint64(k, true)); k += 8; if (!changeAmount) bad(); if (change === 2) { const sl = b[k++]; if (sl > 34 || b.length < k + sl) bad(); changeSpk = hex(b.subarray(k, k + sl)); k += sl; } }
    const body = k;
    if (b.length < k + 2) bad(); const tl = b[k] | b[k + 1] << 8; if (!tl || b.length - k - 2 !== tl) bad();
    let t; try { t = readTx(b.subarray(k + 2)); } catch (e) { throw new Error('The deposit transaction cannot be read'); }
    if (!eq(t.txid, b.subarray(42, 74)) || vout >= t.outs.length) throw new Error('The deposit transaction is not the one the payment names');
    const [val, spk] = t.outs[vout];
    if (spk.length !== 34 || spk[0] !== 0 || spk[1] !== 0x20 || hex(spk.subarray(2)) !== program) throw new Error('That deposit does not pay this vault');
    if (Number(val) !== amount) throw new Error('The deposit is not the amount the payment gives');
    if (!SIM_LEVELS.includes(level & 0x7f)) throw new Error('Level ' + (level & 0x7f) + ' is not made by a KEY');
    const paid = recipients[0][0] + changeAmount; if (paid > amount) throw new Error('The payment gives out more than the vault holds');
    if (!simFeeOk(amount, amount - paid)) throw new Error('Fee too high: check the fee (the KEY refuses over half the vault, or over 210,000 sats)');
    if (sim.recs[program]) throw new Error('This vault was already opened. A vault opens once');
    const x = await simLoad(), ap = cat(b.subarray(10, 42), b.subarray(42, 86), b.subarray(87, body)); simIo().set(ap);   // program, the coin, the payment
    const n = x.sim_approve(index, level, ap.length); if (n < 0) throw new Error('Refused: ' + (n === -2 ? 'it is not a strong vault of this KEY (other words, number or level)' : SIM_ERR[n] || 'code ' + n));
    const r = simIo().slice(0, n); simIo().fill(0);
    const hash = hex(r.subarray(0, 32)), nonce = hex(r.subarray(32, 64)), changeLock = change === 1 ? r.slice(64) : null;
    if (change === 1) changeSpk = '0020' + hex(parseLock(changeLock).program);
    const had = Array.isArray(sim.ap2[program]) ? sim.ap2[program] : [];
    if (!had.includes(hash) && had.length >= 3) throw new Error('Approval limit reached: a vault takes at most 3 approved payments');
    const again = !had.includes(hash) && had.length >= 1;   // 13 Dec 2026: as the KEY, a warning and a confirm, up to 3
    closeScanner(); simView = { at: 'pay', pay: { level, index, program, amount, recipients, change, changeAmount, changeSpk, changeLock: changeLock ? hex(changeLock) : null, fee: amount - paid, hash, nonce, again } }; screen = 'sim'; render();
  } catch (e) { scannerMsg('bad', e.message); }
}
/* ENTER: the approval is kept (the approval hash, outputs and coin, as the G0's PQA2 record), then the number is shown (FVNR) */
function simApprovePay(p, out) {
  try {
    const had = Array.isArray(sim.ap2[p.program]) ? sim.ap2[p.program] : [];
    if (!had.includes(p.hash)) { sim.ap2[p.program] = had.concat([p.hash]); simSave(); }
    if (!(JSON.parse(localStorage.getItem(SIMKEY)).ap2[p.program] || []).includes(p.hash)) throw new Error('The approval could not be kept, so no number is shown');
    const cl = p.changeLock ? unhex(p.changeLock) : null;
    const reply = cat(new TextEncoder().encode('FVNR'), new Uint8Array([1]), unhex(p.nonce), new Uint8Array([p.change]), cl ? cat(new Uint8Array([cl.length & 255, cl.length >> 8]), cl) : new Uint8Array(0));
    simView = { at: 'nonce', reply, change: p.change }; render();
  } catch (e) { setMsg(out, 'bad', e.message); }
}
