// The page's UR reader against frames made by the KEY's own encoder (src/ur_psbt.h, built on the host).
const C = require('./core_node.js'); const fs = require('fs'); const V = require('../vectors.json');
const D = process.argv[2]; let fails = 0; const ok = (c, m) => { console.log((c ? '  ok   ' : '  FAIL ') + m); if (!c) fails++; };
for (const [name, hexp] of [['fvpl', V.fvpl_hex], ['fvpw', V.fvpw_hex]]) {
  const fr = fs.readFileSync(`${D}/${name}_frames.txt`, 'utf8').trim().split('\n'), total = +fr[0].split('/')[2 - 1].split('-')[1];
  const seqOf = f => +f.split('/')[1].split('-')[0];
  let all = true, two = true;
  for (let drop = 1; drop <= total; drop++) { const c = new C.URCollector(); for (const f of fr) if (seqOf(f) !== drop) c.add(f); if (!c.done || C.hex(c.done) !== hexp) all = false; }
  for (let a = 1; a <= total; a++) for (let b = a + 1; b <= total; b++) { const c = new C.URCollector(); for (const f of fr) { const q = seqOf(f); if (q !== a && q !== b) c.add(f); } if (!c.done || C.hex(c.done) !== hexp) two = false; }
  ok(all, `${name}: any one plain part never seen, rebuilt from the KEY's mixed parts (${total} parts, ${fr.length} frames)`);
  ok(two, `${name}: any two plain parts never seen, rebuilt`);
  const c = new C.URCollector(); for (const f of fr.slice().reverse()) c.add(f); ok(c.done && C.hex(c.done) === hexp, `${name}: frames in any order`);
}
console.log(fails ? fails + ' FAILED' : 'FOUNTAIN PASSED');
