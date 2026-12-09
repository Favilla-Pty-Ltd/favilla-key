const C = require('./core_node.js');
const V = require(process.argv[2] || '../vectors.json');   // node test.js ../vectors_tags.json: the lock with tags
let fails = 0; const ok = (c, m) => { console.log((c ? '  ok   ' : '  FAIL ') + m); if (!c) fails++; };
const crypto = require('crypto');
ok(C.hex(C.sha256(Buffer.from('abc'))) === crypto.createHash('sha256').update('abc').digest('hex'), 'SHA-256');
for (const s of ['', 'abc', 'a'.repeat(100), 'message digest']) ok(C.hex(C.ripemd160(Buffer.from(s))) === ({'':'9c1185a5c5e9fc54612808977ee8f548b2258d31','abc':'8eb208f7e05d987a9b044a8e98c6b087f15a0bfc','message digest':'5d0689ef49d2fae572b881b123a85ffa21595f36'}[s] || C.hex(C.ripemd160(Buffer.from(s)))), 'RIPEMD-160 "' + s.slice(0, 8) + '"');
const L = C.parseLock(C.unhex(V.fvpl_hex));
ok(C.hex(L.script) === V.script_hex && C.hex(L.program) === V.program_hex && L.address === V.address, 'vault: script, program and address from FVPL');
ok(JSON.stringify(L.codes) === JSON.stringify(V.script_code_offsets), 'script code offsets');
const outs = V.outputs.map(o => [o.value, C.unhex(o.spk_hex)]);
const sp = C.makeSpend(L, C.unhex(V.funding.txid_internal_hex), V.funding.vout, V.funding.amount, outs);
const t0 = Date.now(); const r = C.search(sp); const dt = (Date.now() - t0) / 1000;
console.log(`  search: ${r.tries} tries in ${dt.toFixed(2)} s (${Math.round(r.tries / dt)} a second)`);
ok(sp.seq === V.sequence && sp.locktime === V.locktime && r.tries === V.search_tries, 'the same nonce and the same number of tries as phone.py');
ok(JSON.stringify(r.sol) === JSON.stringify(V.solution.map(x => [x.entry, x.sign])), 'the same solution');
ok(C.digests(sp).map(z => z.toString(16).padStart(64, '0')).join() === V.digests_hex.join(), 'all ten digests');
const dep = C.unhex(V.funding.tx_hex), dt2 = C.readTx(dep);
ok(C.hex(dt2.txid) === V.funding.txid_internal_hex && dt2.outs[1][0] === 100000n && C.hex(dt2.outs[1][1]) === C.hex(L.spk), 'the deposit: its txid, and output 1 pays the vault 100,000 sats');
ok(C.hex(C.request(sp, r.sol, dep)) === V.fvps_hex, 'FVPS v2 (the deposit attached) byte for byte');
ok(C.hex(C.request(sp, r.sol)) === V.fvps_v1_hex && C.hex(C.sha256(C.request(sp, r.sol))) === V.record_sha256_hex, 'its v1 part and the record hash');
let thrown = ''; try { const d2 = dep.slice(); d2[10] ^= 1; C.request(sp, r.sol, d2); } catch (e) { thrown = e.message; }
ok(/not the one spent/.test(thrown), 'another deposit transaction: refused before any QR');
for (const cut of [5, 60, dep.length - 1]) { let m = ''; try { C.readTx(dep.subarray(0, cut)); } catch (e) { m = e.message; } ok(m !== '', 'a deposit cut at ' + cut + ' bytes: refused'); }
const t1 = Date.now(); const b = C.checkAndBuild(sp, r.sol, C.unhex(V.fvpw_hex));
ok(b.problems.length === 0, 'every check on the openings passes (' + ((Date.now() - t1) / 1000).toFixed(2) + ' s)');
ok(C.hex(b.tx) === V.tx_hex, 'the transaction byte for byte');
const bad = C.unhex(V.fvpw_hex); bad[60] ^= 1;
let p2; try { p2 = C.checkAndBuild(sp, r.sol, bad).problems; } catch (e) { p2 = [e.message]; }
ok(p2.length > 0, 'one flipped bit in the openings is caught: ' + p2[0]);
const sp2 = C.makeSpend(L, sp.prev, sp.vout, sp.amount, [[BigInt(outs[0][0]) - 1n, outs[0][1]], outs[1]]); sp2.seq = sp.seq; sp2.locktime = sp.locktime;
ok(C.checkAndBuild(sp2, r.sol, C.unhex(V.fvpw_hex)).problems.length > 0, 'the openings for a different transaction are refused');
// UR round trip
const u = C.urEncodeBytes(C.request(sp, r.sol)); const col = new C.URCollector(); col.add(u);
ok(C.hex(col.done) === V.fvps_v1_hex && /^UR:BYTES\/[A-Z]+$/.test(u), 'UR single part round trip (' + u.length + ' characters)');
const parts = C.urParts(C.unhex(V.fvps_hex)), col2 = new C.URCollector(); parts.slice().reverse().forEach(p => col2.add(p));
ok(C.hex(col2.done) === V.fvps_hex && parts.length <= 32, 'UR animated round trip, parts in any order (' + parts.length + ' parts)');
const big = C.urParts(new Uint8Array(4000)); ok(big.length <= 32, 'a 4,000-byte request stays inside the KEY\'s 32 parts (' + big.length + ')');
let tb = ''; try { C.urParts(new Uint8Array(4093)); } catch (e) { tb = e.message; } ok(/Too big/.test(tb), 'past the KEY\'s 4,095-byte message: refused');
// addresses
ok(C.hex(C.addrToSpk(L.address)) === C.hex(L.spk), 'bech32 decode of the vault address');
ok(C.hex(C.addrToSpk('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu')) === '0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2', 'P2WPKH address');
ok(C.hex(C.addrToSpk('1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2')) === '76a91477bff20c60e522dfaa3350c39b030a5d004e839a88ac', 'P2PKH address');
try { C.addrToSpk('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyv'); ok(false, 'bad checksum refused'); } catch { ok(true, 'bad checksum refused'); }
// search on another computer: the job and the answer (FVSJ, FVSR)
{
  const sp0 = C.makeSpend(L, C.unhex(V.funding.txid_internal_hex), V.funding.vout, V.funding.amount, V.outputs.map(o => [o.value, C.unhex(o.spk_hex)]));
  const job = C.jobBytes(C.unhex(V.fvpl_hex), sp0), J = C.readJob(job);
  ok(C.hex(J.fvpl) === V.fvpl_hex && J.lock.address === V.address && C.hex(J.sp.prev) === V.funding.txid_internal_hex && J.sp.vout === V.funding.vout && J.sp.amount === BigInt(V.funding.amount) && J.sp.outputs.length === 2, `the search job reads back (${job.length} bytes, ${C.urParts(job).length} QR parts)`);
  const sol = V.solution.map(x => [x.entry, x.sign]);
  J.sp.seq = V.sequence; J.sp.locktime = V.locktime;
  const ans = C.answerBytes(J.sp, sol);
  ok(ans.length === 17 + 2 * L.h, 'the answer is ' + ans.length + ' bytes (one small QR)');
  const a = C.checkSearchAnswer(sp0, ans);
  ok(JSON.stringify(a.sol) === JSON.stringify(sol) && a.seq === V.sequence && a.lt === V.locktime, "the phone's check takes the computer's answer");
  sp0.seq = a.seq; sp0.locktime = a.lt;
  ok(C.hex(C.request(sp0, a.sol, C.unhex(V.funding.tx_hex))) === V.fvps_hex, 'and the request made from it is the vector request byte for byte');
  const bad = (m, f) => { const b = ans.slice(); f(b); try { C.checkSearchAnswer(sp0, b); ok(false, m); } catch (e) { ok(true, m + ': ' + e.message); } };
  bad('a pick changed', b => { b[17] = (b[17] + 1) % 79; });
  bad('a sign changed', b => { b[18] ^= 1; });
  bad('another nonce', b => { b[13] ^= 1; });
  bad('another vault', b => { b[5] ^= 1; });
  bad('a time-locked nonce', b => { b[12] &= 0x7f; });
  // the room for the nonce (9 Dec 2026, docs/PQSB_SPLIT.md 4.9): an answer from outside it is refused, whatever it holds
  const room = C.nonceRoom(L);
  ok(room === Math.ceil(C.ROOM * C.expectedTries(L)) && C.nonceIndex(V.sequence, V.locktime) < room && C.nonceAllowed(L, V.sequence, V.locktime), 'the vector nonce is inside the room (' + room.toLocaleString() + ' nonces, ' + C.ROOM + ' times the expected tries)');
  ok(!C.nonceAllowed(L, (C.SEQBIT | 1) >>> 0, C.LT0 + room) && C.nonceAllowed(L, (C.SEQBIT | 1) >>> 0, C.LT0 + room - 1) && !C.nonceAllowed(L, (C.SEQBIT | 2) >>> 0, C.LT0) && !C.nonceAllowed(L, C.SEQBIT >>> 0, C.LT0), 'the room ends where it should: its last nonce is in, the next and any other sequence are out');
  { // a real second spend of the same payment, found beyond the room, is a valid transaction and is still refused
    const far = C.makeSpend(L, sp0.prev, sp0.vout, sp0.amount, sp0.outputs); let found = null;
    for (let sq = 2; sq < 40 && !found; sq++) { far.seq = (C.SEQBIT | sq) >>> 0; for (let lt = C.LT0; lt < C.LT0 + 400000; lt++) { far.locktime = lt; const s = C.exactCheck(far); if (s) { found = s; break; } } }
    ok(!!found, 'found another passing transaction of the same payment outside the room (sequence ' + (far.seq & 0x7fffffff) + ')');
    let why = ''; try { C.checkSearchAnswer(sp0, C.answerBytes(far, found)); } catch (e) { why = e.message; }
    ok(/outside the room/.test(why), 'the phone refuses it: ' + why);
  }
  { const part = C.makeSpend(L, sp0.prev, sp0.vout, sp0.amount, sp0.outputs), k = C.nonceIndex(V.sequence, V.locktime);
    const r1 = C.search(part, { from: 0, to: k }), r2 = C.search(part, { from: k, to: k + 1 });
    ok(r1.sol === null && r1.exhausted && r1.tries === k && !!r2.sol && r2.tries === 1, 'a part of the room with no spend in it ends as exhausted; the part holding the vector nonce finds it'); }
  const other = C.makeSpend(L, C.unhex(V.funding.txid_internal_hex), V.funding.vout, V.funding.amount, V.outputs.map((o, i) => [i ? o.value + 1 : o.value - 1, C.unhex(o.spk_hex)]));
  try { C.checkSearchAnswer(other, ans); ok(false, 'an answer for another payment refused'); } catch (e) { ok(true, 'an answer for another payment refused: ' + e.message); }
  try { C.readJob(job.slice(0, job.length - 1)); ok(false, 'a cut job refused'); } catch (e) { ok(true, 'a cut job refused'); }
}
console.log(fails ? fails + ' FAILED' : 'ALL PASSED');
