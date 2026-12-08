// The KEY's code in the browser build against the KEY's code on the host (../vectors.json, made by host_pqv):
// the same public lock and the same openings, byte for byte, from the same words.
const fs = require('fs'); const V = require(process.argv[2] || '../vectors.json');   // node simtest.js ../vectors_tags.json: the lock with tags (V2)
V.level = V.level_byte !== undefined ? V.level_byte : V.level;
const hex = b => Buffer.from(b).toString('hex'), unhex = h => Uint8Array.from(Buffer.from(h, 'hex'));
let bad = 0; const ok = (c, m) => { console.log((c ? '  ok   ' : '  FAIL ') + m); if (!c) bad++; };
(async () => {
  const { instance } = await WebAssembly.instantiate(fs.readFileSync(__dirname + '/sim.wasm'), {}); const x = instance.exports;
  const io = () => new Uint8Array(x.memory.buffer, x.sim_io(), 8192);
  const words = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  io().set(new TextEncoder().encode(words)); x.sim_seed(words.length);
  let n = x.sim_export(V.lock_number, V.level);
  ok(n > 0 && hex(io().subarray(0, n)) === V.fvpl_hex, 'the public lock is the vector\'s (' + n + ' bytes)');
  const v1 = unhex(V.fvps_v1_hex);
  io().set(v1); n = x.sim_spend(V.lock_number, V.level, v1.length, 0);
  const s = io().slice(0, n), dv = new DataView(s.buffer);
  ok(n === 17 + 2 * 43 && Number(dv.getBigUint64(0, true)) === V.funding.amount && s[16] === V.outputs.length && Number(dv.getBigUint64(17, true)) === V.outputs[0].value, 'check only: the summary (amount ' + Number(dv.getBigUint64(0, true)) + ', fee ' + Number(dv.getBigUint64(8, true)) + ')');
  io().set(v1); n = x.sim_spend(V.lock_number, V.level, v1.length, 1);
  ok(n > 0 && hex(io().subarray(0, n)) === V.fvpw_hex, 'the openings are the vector\'s (' + n + ' bytes)');
  const b = v1.slice(); b[b.length - 1] ^= 1; io().set(b); n = x.sim_spend(V.lock_number, V.level, b.length, 1);
  ok(n < 0, 'a changed request is refused (' + n + ')');
  n = x.sim_export(3, 81); ok(n < 0, 'an unknown level is refused (' + n + ')');
  n = x.sim_export(3, 88); ok(n === 4 + 1 + 1 + 4 + 32 + 33 + 1 + 79 * 27, 'a level 88 lock is made');
  n = x.sim_export(3, 0x80 | 88); ok(n === 4 + 1 + 1 + 4 + 32 + 33 + 1 + 113 * 27, 'a level 88 lock with tags (V2) is made: 113 commitments');
  console.log(bad ? bad + ' FAILED' : 'SIM PASSED'); process.exit(bad ? 1 : 0);
})();
