/* The search on a graphics card (WebGPU), 7 Dec 2026. The card runs only the fast filter of core.js's
   search(): for each locktime, the top 48 bits of the two digests, d = 2(x0 - x1) mod 2^48, looked up in
   the filter's table. The locktimes that pass come back and the processor runs exactCheck on each, as
   in search(). Nothing secret is on the card: the same public numbers the processor's search uses.
   Before every search gpuSelfTest() compares the card with the processor: the exact d of 1,024
   locktimes of this very spend, then the table lookup on a table made from them. Any difference and
   the card is not used. */
"use strict";
/* The kernel (8 Dec 2026 rework, "get it computing harder"): SHA-256 fully unrolled with the message schedule as
   16 named words (no arrays to spill), 256 threads a group, the filter's table copied into the group's own fast
   memory once, the locktime's four bytes placed with two selects per word, and only the two words of the second
   hash that are needed. The host keeps several batches queued so the card never waits. */
const GPU_K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
const GPU_TAB_MAX = 512, GPU_GROUP = 256;
function gpuWgsl() {
  const h = n => '0x' + (n >>> 0).toString(16) + 'u';
  // one compression, unrolled: state in a..h, the schedule as w0..w15 (a ring), 64 rounds
  let cmp = 'fn compress(s: array<u32, 8>, w: array<u32, 16>) -> array<u32, 8> {\n';
  for (let i = 0; i < 16; i++) cmp += `  var w${i} = w[${i}];\n`;
  cmp += '  var a = s[0]; var b = s[1]; var c = s[2]; var d = s[3]; var e = s[4]; var f = s[5]; var g = s[6]; var hh = s[7]; var t1 = 0u; var t2 = 0u;\n';
  for (let t = 0; t < 64; t++) {
    const wi = 'w' + (t % 16);
    if (t >= 16) cmp += `  ${wi} = ${wi} + sg0(w${(t + 1) % 16}) + w${(t + 9) % 16} + sg1(w${(t + 14) % 16});\n`;
    cmp += `  t1 = hh + bs1(e) + ((e & f) ^ (~e & g)) + ${h(GPU_K[t])} + ${wi}; t2 = bs0(a) + ((a & b) ^ (a & c) ^ (b & c)); hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;\n`;
  }
  cmp += '  return array<u32, 8>(s[0] + a, s[1] + b, s[2] + c, s[3] + d, s[4] + e, s[5] + f, s[6] + g, s[7] + hh);\n}\n';
  // the tail words of a midstate with the locktime's bytes placed (q: its first word, r: the byte in it)
  const words = base => Array.from({ length: 16 }, (_, i) => `    word(m, ${base + i}u) | select(0u, v0, q == ${base + i}u) | select(0u, v1, q + 1u == ${base + i}u)`).join(',\n');
  return `
struct P { lt0: u32, per: u32, nthreads: u32, cap: u32, ntab: u32, mode: u32, nlt: u32, pad: u32 };
struct M { st: array<vec4<u32>, 2>, nb: u32, q: u32, r: u32, pad: u32, words: array<vec4<u32>, 8> };
@group(0) @binding(0) var<uniform> p: P;
@group(0) @binding(1) var<uniform> mids: array<M, 2>;
@group(0) @binding(2) var<storage, read> tab: array<vec4<u32>>;
@group(0) @binding(3) var<storage, read_write> outv: array<atomic<u32>>;
@group(0) @binding(4) var<storage, read_write> dbg: array<u32>;
var<workgroup> wtab: array<vec4<u32>, ${GPU_TAB_MAX}>;
fn rotr(x: u32, n: u32) -> u32 { return (x >> n) | (x << (32u - n)); }
fn sg0(x: u32) -> u32 { return rotr(x, 7u) ^ rotr(x, 18u) ^ (x >> 3u); }
fn sg1(x: u32) -> u32 { return rotr(x, 17u) ^ rotr(x, 19u) ^ (x >> 10u); }
fn bs0(x: u32) -> u32 { return rotr(x, 2u) ^ rotr(x, 13u) ^ rotr(x, 22u); }
fn bs1(x: u32) -> u32 { return rotr(x, 6u) ^ rotr(x, 11u) ^ rotr(x, 25u); }
${cmp}
fn word(m: u32, i: u32) -> u32 { return mids[m].words[i >> 2u][i & 3u]; }
// The top 48 bits of sha256d(head || lt || 01000000) as (top 32, next 16), from midstate m. B: lt's bytes, first byte on top.
fn top48(m: u32, B: u32) -> vec2<u32> {
  let q = mids[m].q; let r = mids[m].r;
  let v0 = B >> (8u * r); let v1 = select(0u, B << (32u - 8u * r), r > 0u);
  let a = mids[m].st[0]; let b = mids[m].st[1];
  var s = compress(array<u32, 8>(a.x, a.y, a.z, a.w, b.x, b.y, b.z, b.w), array<u32, 16>(
${words(0)}));
  if (mids[m].nb == 2u) {
    s = compress(s, array<u32, 16>(
${words(16)}));
  }
  let r2 = compress(array<u32, 8>(0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u),
                    array<u32, 16>(s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], 0x80000000u, 0u, 0u, 0u, 0u, 0u, 0u, 256u));
  return vec2<u32>(r2[0], r2[1] >> 16u);
}
fn le(a: u32, b: u32, c: u32, d: u32) -> bool { return a < c || (a == c && b <= d); }
@compute @workgroup_size(${GPU_GROUP})
fn main(@builtin(global_invocation_id) gid: vec3<u32>, @builtin(num_workgroups) nw: vec3<u32>, @builtin(local_invocation_index) li: u32) {
  for (var i = li; i < min(p.ntab, ${GPU_TAB_MAX}u); i = i + ${GPU_GROUP}u) { wtab[i] = tab[i]; }
  workgroupBarrier();
  let tid = gid.x + gid.y * nw.x * ${GPU_GROUP}u;
  if (tid >= p.nthreads) { return; }
  for (var k = 0u; k < p.per; k++) {
    let idx = tid * p.per + k;
    if (idx >= p.nlt) { return; }
    let lt = p.lt0 + idx;
    let B = ((lt & 0xffu) << 24u) | ((lt & 0xff00u) << 8u) | ((lt >> 8u) & 0xff00u) | (lt >> 24u);
    let x0 = top48(0u, B); let x1 = top48(1u, B);
    // u = x0 - x1 mod 2^48, then d = 2u mod 2^48, as (top 32, low 16)
    var ub = x0.y - x1.y; var borrow = 0u;
    if (x0.y < x1.y) { ub = ub + 65536u; borrow = 1u; }
    let ua = x0.x - x1.x - borrow;
    let db2 = ub * 2u;
    let db = db2 & 0xffffu; let da = (ua << 1u) | (db2 >> 16u);
    if (p.mode == 1u) { dbg[2u * idx] = da; dbg[2u * idx + 1u] = db; continue; }
    var lo = 0i; var hi = i32(p.ntab) - 1i; var kk = -1i;
    while (lo <= hi) {
      let mid = (lo + hi) >> 1u;
      let t = wtab[mid];
      if (le(t.x, t.y, da, db)) { kk = mid; lo = mid + 1i; } else { hi = mid - 1i; }
    }
    if (kk < 0i) { continue; }
    let t = wtab[kk];
    if (!le(da, db, t.z, t.w)) { continue; }
    let n = atomicAdd(&outv[0], 1u);
    if (n < p.cap) { atomicStore(&outv[1u + n], lt); }
  }
}`;
}
const GPU_WGSL = gpuWgsl();

/* A midstate for the card: st 8 | blocks | q | r | 0 | the tail words (32), the locktime's slot zero. */
function gpuMidWords(m) {
  const w = new Uint32Array(44); w.set(m.st, 0); w[8] = m.tail.length / 64; w[9] = m.off >> 2; w[10] = m.off & 3;
  for (let i = 0; i < m.tail.length / 4; i++) w[12 + i] = (m.tail[4 * i] << 24 | m.tail[4 * i + 1] << 16 | m.tail[4 * i + 2] << 8 | m.tail[4 * i + 3]) >>> 0;
  for (let j = 0; j < 4; j++) { const q = m.off + j; w[12 + (q >> 2)] &= ~(255 << (24 - 8 * (q & 3))) >>> 0; }
  return w;
}
function gpuTableWords(tab) {
  const n = Math.max(1, tab.lo.length), w = new Uint32Array(4 * n);
  for (let i = 0; i < tab.lo.length; i++) { w[4 * i] = Math.floor(tab.lo[i] / 65536); w[4 * i + 1] = tab.lo[i] % 65536; w[4 * i + 2] = Math.floor(tab.hi[i] / 65536); w[4 * i + 3] = tab.hi[i] % 65536; }
  return w;
}
/* d for one locktime on the processor, exactly as search() computes it. */
function cpuD(m0, m1, lt) { const M48 = 2 ** 48; let u = top48(m0, lt) - top48(m1, lt); if (u < 0) u += M48; let d = u * 2; if (d >= M48) d -= M48; return d; }
function tableHas(tab, d) { let lo = 0, hi = tab.lo.length - 1, k = -1; while (lo <= hi) { const mid = (lo + hi) >> 1; if (tab.lo[mid] <= d) { k = mid; lo = mid + 1; } else hi = mid - 1; } return k >= 0 && d <= tab.hi[k]; }

async function gpuOpen() {
  if (!navigator.gpu) throw new Error('this browser has no WebGPU');
  // a browser on a virtual display can leave this unanswered for ever: 8 seconds, then the caller falls back to the processor
  const adapter = await Promise.race([navigator.gpu.requestAdapter({ powerPreference: 'high-performance' }),
    new Promise((_, no) => setTimeout(() => no(new Error('the browser did not answer about its graphics card in 8 seconds')), 8000))]);
  if (!adapter) throw new Error('no graphics card was offered to the page');
  const device = await adapter.requestDevice();
  const module = device.createShaderModule({ code: GPU_WGSL });
  const info = await module.getCompilationInfo(); const errs = info.messages.filter(m => m.type === 'error');
  if (errs.length) throw new Error('the search code did not compile: ' + errs[0].message);
  const pipeline = await device.createComputePipelineAsync({ layout: 'auto', compute: { module, entryPoint: 'main' } });
  const ai = adapter.info || {}; const name = [ai.vendor, ai.architecture, ai.description].filter(Boolean).join(' ') || 'graphics card';
  const CAP = 4096, DBG = 1024, PER = 32;
  const buf = (size, usage) => device.createBuffer({ size, usage });
  const mids = buf(2 * 176, GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST);
  let tab = buf(16, GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST), ntab = 0;
  const dbg = buf(DBG * 8, GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC);
  const readDbg = buf(DBG * 8, GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST);
  // four slots, so several batches can be queued on the card at once
  const slots = Array.from({ length: 4 }, () => ({ params: buf(32, GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST),
    out: buf((CAP + 1) * 4, GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC | GPUBufferUsage.COPY_DST),
    rd: buf((CAP + 1) * 4, GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST), busy: null, group: null }));
  const bind = () => { for (const s of slots) s.group = device.createBindGroup({ layout: pipeline.getBindGroupLayout(0), entries: [s.params, mids, tab, s.out, dbg].map((b, i) => ({ binding: i, resource: { buffer: b } })) }); };
  bind();
  let lost = null, next = 0; device.lost.then(i => { lost = i.message || 'the graphics card was lost'; });
  const g = {
    name, CAP, DBG,
    setMids(m0, m1) { const w = new Uint32Array(88); w.set(gpuMidWords(m0), 0); w.set(gpuMidWords(m1), 44); device.queue.writeBuffer(mids, 0, w); },
    setTable(t) { if (t.lo.length > GPU_TAB_MAX) throw new Error('the filter table is too big for the card (' + t.lo.length + ' entries)');
      const w = gpuTableWords(t); ntab = t.lo.length; if (tab.size < w.byteLength) { tab.destroy(); tab = buf(w.byteLength, GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST); bind(); } device.queue.writeBuffer(tab, 0, w); },
    /* Run nlt locktimes from lt0: mode 0 the filter (the locktimes that pass, and their count), mode 1 every d.
       Calls may overlap: each takes the next slot, so the card has the next batch before it finishes this one. */
    async run(lt0, nlt, mode = 0) {
      if (lost) throw new Error(lost);
      const s = slots[next]; next = (next + 1) % slots.length;
      while (s.busy) await s.busy;
      let done; s.busy = new Promise(r => { done = r; });
      try {
        const per = mode === 1 ? 1 : PER, nthreads = Math.ceil(nlt / per), wgs = Math.ceil(nthreads / GPU_GROUP);
        const X = Math.min(wgs, 65535), Y = Math.ceil(wgs / X);
        device.queue.writeBuffer(s.params, 0, new Uint32Array([lt0 >>> 0, per, nthreads, CAP, ntab, mode, nlt, 0]));
        device.queue.writeBuffer(s.out, 0, new Uint32Array([0]));
        const enc = device.createCommandEncoder(); const pass = enc.beginComputePass();
        pass.setPipeline(pipeline); pass.setBindGroup(0, s.group); pass.dispatchWorkgroups(X, Y); pass.end();
        if (mode === 1) enc.copyBufferToBuffer(dbg, 0, readDbg, 0, Math.min(nlt, DBG) * 8); else enc.copyBufferToBuffer(s.out, 0, s.rd, 0, (CAP + 1) * 4);
        device.queue.submit([enc.finish()]);
        if (mode === 1) {
          await readDbg.mapAsync(GPUMapMode.READ); const w = new Uint32Array(readDbg.getMappedRange().slice(0)); readDbg.unmap();
          return Array.from({ length: Math.min(nlt, DBG) }, (_, i) => w[2 * i] * 65536 + w[2 * i + 1]);
        }
        await s.rd.mapAsync(GPUMapMode.READ); const w = new Uint32Array(s.rd.getMappedRange().slice(0)); s.rd.unmap();
        const count = w[0]; return { count, lts: Array.from(w.subarray(1, 1 + Math.min(count, CAP))).sort((a, b) => a - b) };
      } finally { s.busy = null; done(); }
    },
    destroy() { try { device.destroy(); } catch (e) {} }
  };
  return g;
}

/* The card against the processor on this spend, before every search. Returns a line for the page;
   throws on any difference. */
async function gpuSelfTest(g, sp) {
  const lock = sp.lock, f = lock.D.indexOf(Math.min(...lock.D));
  const m1 = midOf(headOf(sp, lock.codes[f], sp.seq)), m0 = midOf(headOf(sp, lock.codes[f + 1], sp.seq));
  g.setMids(m0, m1);
  const lt0 = LT0 + 12345, n = g.DBG;
  const gd = await g.run(lt0, n, 1);
  const cd = Array.from({ length: n }, (_, i) => cpuD(m0, m1, lt0 + i));
  for (let i = 0; i < n; i++) if (gd[i] !== cd[i]) throw new Error(`the graphics card's digest differs from the processor's at locktime ${lt0 + i}`);
  // the lookup: a table of small windows around some of these d (and one at each end of the range)
  const picks = cd.filter((_, i) => i % 37 === 5).sort((a, b) => a - b), lo = [0], hi = [3];
  for (const d of picks) { const a = Math.max(d - (d % 3), hi[hi.length - 1] + 2), b = d + (d % 2); if (a <= b) { lo.push(a); hi.push(b); } }
  lo.push(2 ** 48 - 4); hi.push(2 ** 48 - 1);
  const t = { lo: Float64Array.from(lo), hi: Float64Array.from(hi) };
  g.setTable(t);
  const r = await g.run(lt0, n, 0);
  const want = []; for (let i = 0; i < n; i++) if (tableHas(t, cd[i])) want.push(lt0 + i);
  if (r.count !== want.length || r.lts.join() !== want.join()) throw new Error(`the graphics card's filter differs from the processor's (${r.count} against ${want.length})`);
  return `${g.name}: ${n.toLocaleString()} digests and the filter match the processor`;
}

/* The search: seq 1, 2, ... over every locktime, the card filtering, the processor checking what passes. Three
   batches are kept queued on the card, each sized to about a fifth of a second (Windows stops a batch that runs
   for two). on.tries(total) now and then; resolves { sol, seq, lt }, null when stopped, or { exhausted: true } when the room held no spend. */
async function gpuSearch(g, sp, on) {
  const lock = sp.lock, f = lock.D.indexOf(Math.min(...lock.D)), tab = filterTable(lock, lock.D[f]);
  g.setTable(tab);
  const DEPTH = 3; let chunk = 1 << 20, tries = 0, last = performance.now();
  const room = nonceRoom(lock), seqs = Math.ceil(room / LTN);          // the room for the nonce (core.js): nothing outside it is tried
  for (let sq = 1; sq <= seqs; sq++) {
    sp.seq = (SEQBIT | sq) >>> 0;
    const m1 = midOf(headOf(sp, lock.codes[f], sp.seq)), m0 = midOf(headOf(sp, lock.codes[f + 1], sp.seq));
    g.setMids(m0, m1);
    const queued = []; let lt = LT0; const ltEnd = LT0 + Math.min(LTN, room - (sq - 1) * LTN);
    while (lt < ltEnd || queued.length) {
      if (on.stopped()) { await Promise.allSettled(queued.map(q => q.p)); return null; }
      while (queued.length < DEPTH && lt < ltEnd) { const n = Math.min(chunk, ltEnd - lt); queued.push({ p: g.run(lt, n, 0), lt0: lt, n }); lt += n; }
      const q = queued.shift(); let r = await q.p;
      let lts = r.lts;
      if (r.count > g.CAP) {                         // too many passed (a wide filter): this range again in small pieces
        lts = []; chunk = Math.max(1024, chunk >> 3);
        for (let a = q.lt0; a < q.lt0 + q.n;) { const n = Math.min(chunk, q.lt0 + q.n - a); const rr = await g.run(a, n, 0); if (rr.count > g.CAP) { chunk = Math.max(256, chunk >> 2); continue; } lts.push(...rr.lts); a += n; }
      }
      tries += q.n; on.tries(tries);
      for (const x of lts) { sp.locktime = x; const sol = exactCheck(sp); if (sol) { await Promise.allSettled(queued.map(z => z.p)); return { sol, seq: sp.seq, lt: x }; } }
      const t = performance.now(), ms = t - last; last = t;     // one batch's turn: aim for 100 to 250 ms
      if (ms < 100 && chunk < (1 << 27)) chunk *= 2; else if (ms > 250 && chunk > (1 << 16)) chunk >>= 1;
    }
  }
  return { exhausted: true };
}
