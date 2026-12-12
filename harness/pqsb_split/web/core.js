/* Favilla quantum vault: the phone's side, for a web page (test tool). Our own code from
   docs/PQSB_SPLIT.md and harness/pqsb_split/phone.py; nothing copied from PQSB. Plain JS, no libraries. */
"use strict";
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const FP = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const NUM = 79, H = 9, K = 4, P = 204n, CUTOFF = 120;
/* Two locks (8 Dec 2026): the lock with pins (79 commitments, 9 positions), and PQSB's lock with tags over groups that
   replaced it (113 commitments, 8 positions, about 20 times fewer tries), named by its level with 0x80 set. */
const TAGS = 0x80, TNUM = 113, TH = 8, TG = 3, TCAP = 1, TSCHED = 'AllBlCllllf', TM = [3, 2, 2];
const LAYOUTS = {};
for (const [lv, f] of [[0, 59], [64, 58], [72, 57], [80, 56], [88, 55]]) { LAYOUTS[lv] = [f, 59, 59, 59, 59, 59, 59, 59, 59]; LAYOUTS[TAGS | lv] = [f, 59, 59, 59, 59, 59, 59, 59]; }
const LT0 = 500000000, LTN = 1 << 29, SEQBIT = 0x80000000;

/* ---------- bytes */
const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
const unhex = s => { s = s.trim(); if (s.length % 2 || /[^0-9a-f]/i.test(s)) throw new Error('not hex'); const o = new Uint8Array(s.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(s.substr(2 * i, 2), 16); return o; };
const cat = (...a) => { let n = 0; for (const x of a) n += x.length; const o = new Uint8Array(n); let k = 0; for (const x of a) { o.set(x, k); k += x.length; } return o; };
const u32le = v => new Uint8Array([v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255]);
const u64le = v => { v = BigInt(v); const o = new Uint8Array(8); for (let i = 0; i < 8; i++) o[i] = Number((v >> BigInt(8 * i)) & 255n); return o; };
const rd32 = (b, k) => (b[k] | b[k + 1] << 8 | b[k + 2] << 16 | b[k + 3] << 24) >>> 0;
const rd64 = (b, k) => { let v = 0n; for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[k + i]); return v; };
const toBig = b => { let v = 0n; for (const x of b) v = (v << 8n) | BigInt(x); return v; };
const fromBig = (v, n) => { const o = new Uint8Array(n); for (let i = n - 1; i >= 0; i--) { o[i] = Number(v & 255n); v >>= 8n; } return o; };
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const varint = n => n < 0xfd ? new Uint8Array([n]) : new Uint8Array([0xfd, n & 255, n >> 8]);
const mod = (a, m = N) => ((a % m) + m) % m;

/* ---------- SHA-256 */
const SK = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
const IV = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
const W = new Uint32Array(64);
function compress(st, b, k) {            // st: Uint32Array(8) updated in place; b: bytes, block at k
  for (let i = 0; i < 16; i++) W[i] = (b[k + 4 * i] << 24 | b[k + 4 * i + 1] << 16 | b[k + 4 * i + 2] << 8 | b[k + 4 * i + 3]) >>> 0;
  compressW(st);
}
function compressW(st) {
  for (let i = 16; i < 64; i++) {
    const x = W[i - 15], y = W[i - 2];
    const s0 = ((x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ (x >>> 3)), s1 = ((y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ (y >>> 10));
    W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
  }
  let a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
  for (let i = 0; i < 64; i++) {
    const S1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
    const t1 = (h + S1 + ((e & f) ^ (~e & g)) + SK[i] + W[i]) | 0;
    const S0 = (a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10);
    const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  st[0] = (st[0] + a) | 0; st[1] = (st[1] + b) | 0; st[2] = (st[2] + c) | 0; st[3] = (st[3] + d) | 0;
  st[4] = (st[4] + e) | 0; st[5] = (st[5] + f) | 0; st[6] = (st[6] + g) | 0; st[7] = (st[7] + h) | 0;
}
function padTail(rem, total) {           // the final block(s) after the whole blocks
  const n = rem.length + 9 <= 64 ? 64 : 128, o = new Uint8Array(n);
  o.set(rem); o[rem.length] = 0x80;
  const bits = BigInt(total) * 8n; for (let i = 0; i < 8; i++) o[n - 1 - i] = Number((bits >> BigInt(8 * i)) & 255n);
  return o;
}
function stBytes(st) { const o = new Uint8Array(32); for (let i = 0; i < 8; i++) { o[4 * i] = st[i] >>> 24; o[4 * i + 1] = st[i] >>> 16; o[4 * i + 2] = st[i] >>> 8; o[4 * i + 3] = st[i]; } return o; }
function sha256(m) {
  const st = new Uint32Array(IV), whole = m.length - (m.length % 64);
  for (let k = 0; k < whole; k += 64) compress(st, m, k);
  const t = padTail(m.subarray(whole), m.length);
  for (let k = 0; k < t.length; k += 64) compress(st, t, k);
  return stBytes(st);
}
const sha256d = m => sha256(sha256(m));

/* ---------- RIPEMD-160 */
const RL = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13];
const RR = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11];
const SL = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6];
const SR = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11];
const KL = [0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e], KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0];
const rol = (x, n) => (x << n | x >>> (32 - n)) >>> 0;
function rf(j, x, y, z) { return j < 16 ? x ^ y ^ z : j < 32 ? (x & y) | (~x & z) : j < 48 ? (x | ~y) ^ z : j < 64 ? (x & z) | (y & ~z) : x ^ (y | ~z); }
function ripemd160(m) {
  const len = m.length, n = ((len + 8) >> 6) + 1, b = new Uint8Array(n * 64);
  b.set(m); b[len] = 0x80; const bits = len * 8; for (let i = 0; i < 4; i++) b[n * 64 - 8 + i] = (bits / 2 ** (8 * i)) & 255;
  let h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
  for (let k = 0; k < n; k++) {
    const X = []; for (let i = 0; i < 16; i++) X[i] = rd32(b, 64 * k + 4 * i);
    let [al, bl, cl, dl, el] = h, [ar, br, cr, dr, er] = h;
    for (let j = 0; j < 80; j++) {
      let t = (al + rf(j, bl, cl, dl) + X[RL[j]] + KL[j >> 4]) >>> 0; t = (rol(t, SL[j]) + el) >>> 0;
      al = el; el = dl; dl = rol(cl, 10); cl = bl; bl = t;
      t = (ar + rf(79 - j, br, cr, dr) + X[RR[j]] + KR[j >> 4]) >>> 0; t = (rol(t, SR[j]) + er) >>> 0;
      ar = er; er = dr; dr = rol(cr, 10); cr = br; br = t;
    }
    const t = (h[1] + cl + dr) >>> 0;
    h = [t, (h[2] + dl + er) >>> 0, (h[3] + el + ar) >>> 0, (h[4] + al + br) >>> 0, (h[0] + bl + cr) >>> 0];
  }
  const o = new Uint8Array(20); h.forEach((v, i) => { for (let j = 0; j < 4; j++) o[4 * i + j] = (v >>> (8 * j)) & 255; });
  return o;
}
const hash160 = m => ripemd160(sha256(m));

/* ---------- bech32 / base58 addresses */
const B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function polymod(v) { let c = 1; for (const x of v) { const t = c >>> 25; c = ((c & 0x1ffffff) << 5) ^ x; [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].forEach((g, i) => { if ((t >> i) & 1) c ^= g; }); } return c >>> 0; }
const hrpx = h => [...h].map(c => c.charCodeAt(0) >> 5).concat([0], [...h].map(c => c.charCodeAt(0) & 31));
function bits(d, f, t, pad) { let acc = 0, n = 0; const o = [], mx = (1 << t) - 1; for (const v of d) { acc = (acc << f) | v; n += f; while (n >= t) { n -= t; o.push((acc >> n) & mx); } } if (pad && n) o.push((acc << (t - n)) & mx); else if (!pad && (n >= f || ((acc << (t - n)) & mx))) throw new Error('padding'); return o; }
function segwitAddr(ver, prog, hrp = 'bc') {
  const d = [ver].concat(bits(prog, 8, 5, true)), k = ver ? 0x2bc830a3 : 1;
  const m = polymod(hrpx(hrp).concat(d, [0, 0, 0, 0, 0, 0])) ^ k;
  return hrp + '1' + d.concat([0, 1, 2, 3, 4, 5].map(i => (m >>> (5 * (5 - i))) & 31)).map(x => B32[x]).join('');
}
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function addrToSpk(a) {
  a = a.trim(); const lo = a.toLowerCase();
  if (lo.startsWith('bc1')) {
    if (a !== lo && a !== a.toUpperCase()) throw new Error('mixed case');
    const i = lo.lastIndexOf('1'), d = [...lo.slice(i + 1)].map(c => { const v = B32.indexOf(c); if (v < 0) throw new Error('bad character'); return v; });
    const c = polymod(hrpx('bc').concat(d)); if (c !== 1 && c !== 0x2bc830a3) throw new Error('bad checksum');
    const ver = d[0], prog = bits(d.slice(1, -6), 5, 8, false);
    if ((ver === 0) !== (c === 1) || ver > 1) throw new Error('unsupported address');
    if (ver === 0 && prog.length !== 20 && prog.length !== 32) throw new Error('bad program');
    if (ver === 1 && prog.length !== 32) throw new Error('bad program');
    return new Uint8Array([ver ? 0x51 : 0, prog.length, ...prog]);
  }
  let v = 0n; for (const ch of a) { const x = B58.indexOf(ch); if (x < 0) throw new Error('not an address'); v = v * 58n + BigInt(x); }
  const raw = fromBig(v, 25); if (!eq(sha256d(raw.subarray(0, 21)).subarray(0, 4), raw.subarray(21))) throw new Error('bad checksum');
  if (raw[0] === 0) return cat(new Uint8Array([0x76, 0xa9, 0x14]), raw.subarray(1, 21), new Uint8Array([0x88, 0xac]));
  if (raw[0] === 5) return cat(new Uint8Array([0xa9, 0x14]), raw.subarray(1, 21), new Uint8Array([0x87]));
  throw new Error('not a mainnet address');
}

/* ---------- UR (bytes), as the KEY writes and reads it */
const CRCT = (() => { const t = new Uint32Array(256); for (let i = 0; i < 256; i++) { let c = i; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[i] = c >>> 0; } return t; })();
const crc32 = b => { let c = 0xffffffff; for (const x of b) c = CRCT[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const BWI = (() => { const m = {}; BW.forEach((w, i) => { m[w[0] + w[3]] = i; }); return m; })();
function bwDecode(s) {
  if (s.length % 2) throw new Error('bad bytewords');
  const o = new Uint8Array(s.length / 2); for (let i = 0; i < o.length; i++) { const v = BWI[s.substr(2 * i, 2)]; if (v === undefined) throw new Error('bad bytewords'); o[i] = v; }
  if (o.length < 5) throw new Error('short'); const body = o.subarray(0, o.length - 4);
  if (crc32(body) !== ((o[o.length - 4] << 24 | o[o.length - 3] << 16 | o[o.length - 2] << 8 | o[o.length - 1]) >>> 0)) throw new Error('bad checksum');
  return body;
}
function bwEncode(b) { const c = crc32(b); return Array.from(cat(b, new Uint8Array([c >>> 24, c >>> 16 & 255, c >>> 8 & 255, c & 255])), x => BW[x][0] + BW[x][3]).join(''); }
function cborHead(b, k) {                 // [major, value, next]
  const ib = b[k], mj = ib >> 5, ai = ib & 31;
  if (ai < 24) return [mj, ai, k + 1];
  if (ai === 24) return [mj, b[k + 1], k + 2];
  if (ai === 25) return [mj, b[k + 1] << 8 | b[k + 2], k + 3];
  if (ai === 26) return [mj, (b[k + 1] << 24 | b[k + 2] << 16 | b[k + 3] << 8 | b[k + 4]) >>> 0, k + 5];
  throw new Error('cbor');
}
function cborBytes(b) { const [mj, n, k] = cborHead(b, 0); if (mj !== 2 || k + n !== b.length) throw new Error('not a UR bytes payload'); return b.subarray(k); }
function cborBstr(p) { const n = p.length; const h = n < 24 ? [0x40 | n] : n < 256 ? [0x58, n] : [0x59, n >> 8, n & 255]; return cat(new Uint8Array(h), p); }
function urEncodeBytes(payload) { return ('ur:bytes/' + bwEncode(cborBstr(payload))).toUpperCase(); }
/* Fountain parts as the KEY makes them (src/ur_psbt.h ur_choose_fragments: Xoshiro256** seeded with
   SHA-256(seqNum BE || checksum BE), a Walker-Vose degree sampler, then a shuffle). */
const M64 = (1n << 64n) - 1n, rotl64 = (v, k) => ((v << BigInt(k)) | (v >> BigInt(64 - k))) & M64;
function xoshiro(seed) {
  const d = sha256(seed), s = [0, 1, 2, 3].map(i => toBig(d.subarray(8 * i, 8 * i + 8)));
  const next = () => { const r = (rotl64((s[1] * 5n) & M64, 7) * 9n) & M64, t = (s[1] << 17n) & M64;
    s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t; s[3] = rotl64(s[3], 45); return r; };
  const dbl = () => Number(next()) / 18446744073709551616;
  return { dbl, int: (lo, hi) => Math.floor(dbl() * (hi - lo + 1)) + lo };
}
function chooseDegree(n, rng) {
  const pr = Array.from({ length: n }, (_, i) => 1 / (i + 1)); let sum = 0; for (const x of pr) sum += x;
  const P = pr.map(x => x * n / sum), S = [], L = [], probs = new Array(n).fill(0), al = new Array(n).fill(0);
  for (let i = n - 1; i >= 0; i--) (P[i] < 1 ? S : L).push(i);
  while (S.length && L.length) { const a = S.pop(), g = L.pop(); probs[a] = P[a]; al[a] = g; P[g] += P[a] - 1; (P[g] < 1 ? S : L).push(g); }
  while (L.length) probs[L.pop()] = 1; while (S.length) probs[S.pop()] = 1;
  const r1 = rng.dbl(), r2 = rng.dbl(), i = Math.floor(n * r1);
  return (r2 < probs[i] ? i : al[i]) + 1;
}
function chooseFragments(seq, n, ck) {
  if (seq <= n) return [seq - 1];
  const rng = xoshiro(new Uint8Array([seq >>> 24, (seq >>> 16) & 255, (seq >>> 8) & 255, seq & 255, ck >>> 24, (ck >>> 16) & 255, (ck >>> 8) & 255, ck & 255]));
  const deg = chooseDegree(n, rng), rem = Array.from({ length: n }, (_, i) => i), out = [];
  while (rem.length && out.length < deg) { const i = rng.int(0, rem.length - 1); out.push(rem.splice(i, 1)[0]); }
  return out.sort((a, b) => a - b);
}
class URCollector {                       // plain and mixed parts, as the KEY sends them
  constructor() { this.simple = new Map(); this.mixed = []; this.meta = null; this.done = null; this.seen = new Set(); }
  add(text) {
    const s = text.trim().toLowerCase(); if (!s.startsWith('ur:bytes/')) return false;
    const rest = s.slice(9), sl = rest.split('/');
    if (sl.length === 1) { this.done = cborBytes(bwDecode(sl[0])); return true; }
    const body = bwDecode(sl[1]);
    let [mj, n, k] = cborHead(body, 0); if (mj !== 4 || n !== 5) throw new Error('part');
    const v = []; for (let i = 0; i < 4; i++) { const h = cborHead(body, k); v.push(h[1]); k = h[2]; }
    const [, dn, k2] = cborHead(body, k); const data = body.slice(k2, k2 + dn);
    const [seq, total, mlen, ck] = v;
    if (!this.meta || this.meta.ck !== ck || this.meta.total !== total || this.meta.flen !== dn) { this.simple.clear(); this.mixed = []; this.seen.clear(); this.meta = { total, mlen, ck, flen: dn }; }
    if (this.done || this.seen.has(seq)) return true; this.seen.add(seq);
    this.reduce(chooseFragments(seq, total, ck), data);
    if (this.simple.size === total) {
      const all = cat(...Array.from({ length: total }, (_, i) => this.simple.get(i))).subarray(0, mlen);
      if (crc32(all) !== ck) { this.simple.clear(); this.mixed = []; this.seen.clear(); return false; }
      this.done = cborBytes(all);
    }
    return true;
  }
  reduce(idx, data) {
    const queue = [[idx, data]];
    while (queue.length) {
      let [ix, d] = queue.shift(); d = d.slice();
      ix = ix.filter(i => { const f = this.simple.get(i); if (!f) return true; for (let b = 0; b < d.length; b++) d[b] ^= f[b]; return false; });
      if (ix.length === 0) continue;
      if (ix.length === 1) {
        if (this.simple.has(ix[0])) continue;
        this.simple.set(ix[0], d);
        const keep = []; for (const m of this.mixed) (m[0].includes(ix[0]) ? queue : keep).push(m); this.mixed = keep;
      } else this.mixed.push([ix, d]);
    }
  }
  progress() { return this.meta ? [this.simple.size, this.meta.total] : [0, 0]; }
}
/* ---------- the lock */
function num(v) { if (v === 0) return [0]; if (v <= 16) return [0x50 + v]; const e = []; while (v) { e.push(v & 255); v >>= 8; } if (e[e.length - 1] & 0x80) e.push(0); return [e.length, ...e]; }
function scriptOf(coms, pub, D) {
  const below = []; for (let i = H - 1; i >= 0; i--) { if (i < K) below.push('tag' + i); below.push('T' + i, 'A' + i, 'H' + i, 'B' + i, 'idx' + i); }
  let pool = NUM, top = 0; const depth = l => top + pool + below.length - 1 - below.indexOf(l); const rm = l => below.splice(below.indexOf(l), 1);
  const s = [];
  for (let j = NUM; j >= 1; j--) s.push(20, ...coms[j - 1]);
  for (let i = 0; i < H; i++) {
    if (i < K) s.push(...num(depth('idx' + i)), 0x79); else { s.push(...num(depth('idx' + i)), 0x7a); rm('idx' + i); }
    s.push(0x7a); pool--; top = 1;
    s.push(...num(depth('H' + i)), 0x79, 0xa9, 0x88); top = 0;
    if (i < K) {
      s.push(...num(depth('idx' + i)), 0x7a); rm('idx' + i);
      if (i) s.push(...num(i), 0x93);
      s.push(0x7a); pool--; top = 1;
      s.push(...num(depth('tag' + i)), 0x7a, 0xa6, 0x88); rm('tag' + i); top = 0;
    }
  }
  for (let i = 0; i < pool >> 1; i++) s.push(0x6d); if (pool & 1) s.push(0x75);
  const codes = [0];
  for (let i = 0; i < H; i++) { s.push(0x78, ...num(3), 0x79, 0xad, ...num(3), 0x79, 0x82, ...num(D[i]), 0x88, 0x78, 0xad, 0xab); codes.push(s.length); s.push(0xad, 0xad); }
  s.push(33, ...pub, 0xac);
  return { script: new Uint8Array(s), codes };
}
/* ---------- the lock with tags over groups (their rules, docs/tags.md): one layout, schedule AllBlCllllf, joins 422.
   A, B, C check a group's tag: the group's witness numbers are joined into one number, which picks the tag's
   commitment. l is a lookup of the group whose copy is on top, f a lookup with a number of its own. */
const TEV = (() => {
  const st = [], ev = [], cp = {}, last = {}; let pos = 0;
  [...TSCHED].forEach((c, i) => {
    if ('ABC'.includes(c)) { const g = 'ABC'.indexOf(c); for (let j = 0; j < TM[g]; j++) st.push([g, j]); ev.push(['T', g, null, st.length, null]); }
    else if (c === 'l') { const [g, j] = st.pop(); ev.push(['l', g, j, st.length, pos]); (cp[g] = cp[g] || [])[j] = pos; last[g] = i; pos++; }
    else { ev.push(['f', null, null, st.length, pos]); pos++; }
  });
  return { ev, cp, last };
})();
const tagJoin = (g, w) => TM[g] === 3 ? w[0] - w[1] + w[2] : Math.abs(w[0] - w[1]);
function tagScriptOf(coms, pub, D) {
  const { ev, cp } = TEV, below = []; for (let g = 0; g < TG; g++) below.push('tag' + g);
  for (let i = TH - 1; i >= 0; i--) below.push('T' + i, 'A' + i, 'H' + i, 'B' + i, 'idx' + i);
  let pool = TNUM, top = 0; const depth = l => top + pool + below.length - 1 - below.indexOf(l); const rm = l => below.splice(below.indexOf(l), 1);
  const s = [];
  for (let j = TNUM; j >= 1; j--) s.push(20, ...coms[j - 1]);
  for (const [typ, g, , , p] of ev) {
    if (typ === 'T') {
      for (const q of cp[g]) { s.push(...num(depth('idx' + q)), 0x7a); rm('idx' + q); top++; }
      if (TM[g] === 3) s.push(0x6f, 0x94, 0x94); else s.push(0x6e, 0x94, 0x90); top++;
      s.push(0x7a); pool--;
      s.push(...num(depth('tag' + g)), 0x7a, 0xa6, 0x88); rm('tag' + g); top--;
    } else {
      if (typ === 'f') { s.push(...num(depth('idx' + p)), 0x7a); rm('idx' + p); top++; }
      s.push(0x7a); pool--;
      s.push(...num(depth('H' + p)), 0x79, 0xa9, 0x88); top--;
    }
  }
  for (let i = 0; i < pool >> 1; i++) s.push(0x6d); if (pool & 1) s.push(0x75);
  const codes = [0];
  for (let i = 0; i < TH; i++) { s.push(0x78, ...num(3), 0x79, 0xad, ...num(3), 0x79, 0x82, ...num(D[i]), 0x88, 0x78, 0xad, 0xab); codes.push(s.length); s.push(0xad, 0xad); }
  s.push(33, ...pub, 0xac);
  return { script: new Uint8Array(s), codes };
}
/* the witness number of each position for these openings and these tags' entries, or null (as the KEY) */
function tagRun(ent, tags) {
  const { ev, cp, last } = TEV, pool = Array.from({ length: TNUM }, (_, i) => i), w = [], trank = {};
  for (let i = 0; i < ev.length; i++) { const [typ, g, , above, p] = ev[i];
    if (typ === 'T') { const r = pool.indexOf(tags[g]); if (r < 0) return null; trank[g] = [r, above]; pool.splice(r, 1); }
    else { const r = pool.indexOf(ent[p]); if (r < 0) return null; w[p] = r + above; pool.splice(r, 1);
      if (typ === 'l' && i === last[g] && tagJoin(g, cp[g].map(q => w[q])) - trank[g][1] !== trank[g][0]) return null; } }
  return w;
}
/* the tags' entries for openings by position: the first that fit, or null. A tag's entry stays unopened. */
function tagSolve(ent) {
  const { ev, cp, last } = TEV, opens = new Set(ent);
  const go = (i, pool, trank, w, tags) => {
    if (i === ev.length) return tags;
    const [typ, g, , above, p] = ev[i];
    if (typ === 'T') {
      for (let r = 0; r < pool.length; r++) { const t = pool[r]; if (opens.has(t)) continue;
        const p2 = pool.slice(); p2.splice(r, 1); const tr = trank.slice(); tr[g] = [r, above]; const tg = tags.slice(); tg[g] = t;
        const got = go(i + 1, p2, tr, w, tg); if (got) return got; }
      return null;
    }
    const r = pool.indexOf(ent[p]); if (r < 0) return null;
    const w2 = w.slice(); w2[p] = r + above;
    if (typ === 'l' && i === last[g] && tagJoin(g, cp[g].map(q => w2[q])) - trank[g][1] !== trank[g][0]) return null;
    const p2 = pool.slice(); p2.splice(r, 1);
    return go(i + 1, p2, trank, w2, tags);
  };
  return go(0, Array.from({ length: TNUM }, (_, i) => i), [], [], []);
}
/* how many (order of the openings, aim of the tags) the script takes with only these to show, to cap + 1 */
function tagArrangements(ent, tags, cap = TCAP) {
  const { ev, cp, last } = TEV; let found = 0;
  const go = (i, pool, usedo, usedt, trank, w) => {
    if (found > cap) return;
    if (i === ev.length) { found++; return; }
    const [typ, g, , above, p] = ev[i];
    if (typ === 'T') { for (let x = 0; x < tags.length; x++) { if (usedt >> x & 1) continue; const r = pool.indexOf(tags[x]); if (r < 0) continue;
        const p2 = pool.slice(); p2.splice(r, 1); const tr = trank.slice(); tr[g] = [r, above]; go(i + 1, p2, usedo, usedt | 1 << x, tr, w); } return; }
    for (let x = 0; x < ent.length; x++) { if (usedo >> x & 1) continue; const r = pool.indexOf(ent[x]); if (r < 0) continue;
      const w2 = w.slice(); w2[p] = r + above;
      if (typ === 'l' && i === last[g] && tagJoin(g, cp[g].map(q => w2[q])) - trank[g][1] !== trank[g][0]) continue;
      const p2 = pool.slice(); p2.splice(r, 1); go(i + 1, p2, usedo | 1 << x, usedt, trank, w2); }
  };
  go(0, Array.from({ length: TNUM }, (_, i) => i), 0, 0, [], []);
  return found;
}
function tagAssign(cand) {                 // one entry a position, tags that fit, no more than the cap left: a solution or null
  const out = [];
  const go = i => {
    if (i === TH) { const ent = out.map(x => x[0]), tags = tagSolve(ent); return !!tags && tagArrangements(ent, tags) <= TCAP; }
    for (const c of cand[i]) if (!out.some(x => x[0] === c[0])) { out.push(c); if (go(i + 1)) return true; out.pop(); }
    return false;
  };
  return go(0) ? out.slice() : null;
}
function parseLock(b) {
  if (b.length < 76 || String.fromCharCode(...b.subarray(0, 4)) !== 'FVPL' || (b[4] !== 1 && b[4] !== 2)) throw new Error('not a vault (FVPL v1)');
  const level = b[5], D = LAYOUTS[level], tagged = !!(level & TAGS), n = tagged ? TNUM : NUM; if (!D) throw new Error('unknown level');
  const strong = b[4] === 2; if (strong && !tagged) throw new Error('not a vault (a strong vault has the lock with tags)');   // version 2: a strong vault (docs 13)
  if (b.length !== 76 + n * 27 || b[75] !== n) throw new Error('not a vault (FVPL v1)');
  const L = { level, bits: level & 0x7f, tagged, strong, n, h: D.length, index: rd32(b, 6), program: b.slice(10, 42), pub: b.slice(42, 75), D, coms: [], coarse: [] };
  for (let j = 0; j < n; j++) L.coms.push(b.slice(76 + 20 * j, 96 + 20 * j));
  for (let j = 0; j < n; j++) L.coarse.push(toBig(b.subarray(76 + 20 * n + 7 * j, 83 + 20 * n + 7 * j)));
  Object.assign(L, (tagged ? tagScriptOf : scriptOf)(L.coms, L.pub, D));
  if (!eq(sha256(L.script), L.program)) throw new Error('the script does not match the program');
  L.address = segwitAddr(0, L.program); L.spk = cat(new Uint8Array([0, 32]), L.program);
  return L;
}

/* ---------- the predicate on coarse values (as the KEY) */
function bounds(D) { const b = BigInt(D - 28); return [1n << (8n * b - 9n), (1n << (8n * b - 1n)) - 1n]; }
function coarseTest(d, e, c, D) {
  const w = (1n << P) - 1n, slo = c << P;
  const tlo = e === 1 ? mod(d + slo) : mod(d - (slo + w)), thi = tlo + w;
  if (thi >= N) return 0;
  const [a, L] = bounds(D);
  if ((a <= tlo && thi <= L) || (N - L <= tlo && thi <= N - a)) return 1;
  if ((thi < a || tlo > L) && (thi < N - L || tlo > N - a)) return 0;
  return -1;
}
// 1 if the coarse interval holds a secret for which an opening key would be zero: s = 2 e z1 (key A) or s = -2 e z0
// (key B), mod n (review on PQSB issue 7). The KEY treats such a position as undecided, so the phone leaves it out too.
function zeroRisk(z1, z0, e, c) {
  const lo = c << P, hi = lo + (1n << P) - 1n, E = BigInt(e), sa = mod(2n * E * z1), sb = mod(-2n * E * z0);
  return (sa >= lo && sa <= hi) || (sb >= lo && sb <= hi);
}
function candidates(lock, d, D) {
  const o = []; for (let j = 0; j < lock.n; j++) for (const e of [1, -1]) if (coarseTest(d, e, lock.coarse[j], D) === 1) o.push([j, e]);
  return o;
}
function picks(ent) {
  const pool = Array.from({ length: NUM }, (_, i) => i), idx = [], tags = [];
  for (let i = 0; i < ent.length; i++) {
    const d = pool.indexOf(ent[i]); if (d < 0) return null; pool.splice(d, 1); idx.push(d);
    if (i < K) { if (d + i >= pool.length || ent.slice(i + 1).includes(pool[d + i])) return null; tags.push(pool.splice(d + i, 1)[0]); }
  }
  return [idx, tags];
}
function arrangements(gates, tags, used = new Set(), shown = new Set()) {
  if (used.size === K) { let f = 1; for (let x = 2; x <= H - K; x++) f *= x; return f; }
  let t = 0; const i = used.size;
  for (const g of gates) {
    if (used.has(g)) continue;
    let at = g + 1, skip = i; const gone = x => used.has(x) || shown.has(x);
    while (at < NUM && (gone(at) || skip)) { if (!gone(at)) skip--; at++; }
    if (at < NUM && tags.includes(at) && !shown.has(at)) t += arrangements(gates, tags, new Set([...used, g]), new Set([...shown, at]));
  }
  return t;
}
function assign(cand) {
  const out = [];
  const go = i => {
    if (i === H) { const p = picks(out.map(x => x[0])); return !!p && arrangements(out.map(x => x[0]), p[1]) <= CUTOFF; }
    for (const c of cand[i]) if (!out.some(x => x[0] === c[0])) { out.push(c); if (go(i + 1)) return true; out.pop(); }
    return false;
  };
  return go(0) ? out.slice() : null;
}

/* ---------- the spend */
function makeSpend(lock, prevTxidInternal, vout, amount, outputs) {
  return { lock, prev: prevTxidInternal, vout, amount: BigInt(amount), outputs: outputs.map(([v, s]) => [BigInt(v), s]), seq: (SEQBIT | 1) >>> 0, locktime: LT0 };
}
const outsBytes = sp => cat(...sp.outputs.map(([v, s]) => cat(u64le(v), varint(s.length), s)));
function headOf(sp, at, seq) {
  const code = sp.lock.script.subarray(at), op = cat(sp.prev, u32le(sp.vout));
  return cat(u32le(2), sha256d(op), sha256d(u32le(seq)), op, varint(code.length), code, u64le(sp.amount), u32le(seq), sha256d(outsBytes(sp)));
}
function digests(sp) { const end = cat(u32le(sp.locktime), u32le(1)); return sp.lock.codes.map(at => toBig(sha256d(cat(headOf(sp, at, sp.seq), end)))); }
function exactCheck(sp) {                 // all positions on coarse values, then the pins or the tags: a solution or null
  const z = digests(sp), lock = sp.lock, cand = [];
  for (let i = 0; i < lock.h; i++) {
    const c = candidates(lock, mod(2n * (z[i + 1] - z[i])), lock.D[i]).filter(([j, e]) => !zeroRisk(mod(z[i]), mod(z[i + 1]), e, lock.coarse[j]));
    if (!c.length) return null; cand.push(c);
  }
  return lock.tagged ? tagAssign(cand) : assign(cand);
}
/* Fast filter: the top 48 bits of d against widened windows; superset of the exact test. */
function filterTable(lock, D) {
  const [a, L] = bounds(D), w = (1n << P) - 1n, U = 208n, M48 = 2 ** 48, iv = [];
  const add = (lo, hi) => { lo = mod(lo); hi = mod(hi); let l = Number(lo >> U) - 4, h = Number(hi >> U) + 4;
    if (lo > hi) { iv.push([Math.max(l, 0), M48 - 1]); iv.push([0, h]); return; }
    if (l < 0) { iv.push([0, h]); iv.push([M48 + l, M48 - 1]); } else if (h >= M48) { iv.push([l, M48 - 1]); iv.push([0, h - M48]); } else iv.push([l, h]); };
  for (const c of lock.coarse) { const slo = c << P, shi = slo + w;
    add(a - shi, L - slo); add(N - L - shi, N - a - slo); add(a + slo, L + shi); add(N - L + slo, N - a + shi); }
  iv.sort((x, y) => x[0] - y[0]); const m = [];
  for (const x of iv) { if (m.length && x[0] <= m[m.length - 1][1] + 1) m[m.length - 1][1] = Math.max(m[m.length - 1][1], x[1]); else m.push(x.slice()); }
  return { lo: Float64Array.from(m, x => x[0]), hi: Float64Array.from(m, x => x[1]) };
}
function midOf(head) {                    // midstate + the tail template with the locktime slot
  const st = new Uint32Array(IV), whole = head.length - (head.length % 64);
  for (let k = 0; k < whole; k += 64) compress(st, head, k);
  const tail = padTail(cat(head.subarray(whole), new Uint8Array(8)), head.length + 8);
  const off = head.length - whole; tail[off + 4] = 1;     // sighash ALL after the locktime
  return { st, tail, off };
}
const ST = new Uint32Array(8), ST2 = new Uint32Array(8);
function top48(m, lt) {                   // top 48 bits of sha256d(head || lt || 01000000)
  const t = m.tail; t[m.off] = lt & 255; t[m.off + 1] = (lt >>> 8) & 255; t[m.off + 2] = (lt >>> 16) & 255; t[m.off + 3] = lt >>> 24;
  ST.set(m.st); for (let k = 0; k < t.length; k += 64) compress(ST, t, k);
  for (let i = 0; i < 8; i++) W[i] = ST[i]; W[8] = 0x80000000; for (let i = 9; i < 15; i++) W[i] = 0; W[15] = 256;
  ST2.set(IV); compressW(ST2);
  return (ST2[0] >>> 0) * 65536 + (ST2[1] >>> 16);
}
/* The room for the nonce (9 Dec 2026, docs/PQSB_SPLIT.md 4.9, issue #123). A level is the work of a forger who must
   find a second transaction that one spend's openings satisfy. Whoever runs the search could look instead for two
   passing transactions that open the same entries, one for the owner and one for itself: easy when thousands of
   millions pass, as they do over every sequence and locktime. So the nonce is kept to a fixed room, counted from
   sequence 1, locktime 500,000,000, and only ROOM times the expected tries long: a search finds a spend in it with
   chance 1 - e^-ROOM (99.75% at 6), and only about ROOM transactions pass in all (measured on the vectors: 3 to 4 at ROOM 4), so a searcher has next to nothing to
   choose between. A phone takes no answer from outside the room. Nonce k is sequence 1 + floor(k / 2^29),
   locktime 500,000,000 + k mod 2^29. */
const TRIES = { pins: {0: 2 ** 9, 64: 2 ** 15.79, 72: 2 ** 23.79, 80: 2 ** 31.79, 88: 2 ** 39.79},
                tags: {0: 2 ** 3.46, 64: 2 ** 11.46, 72: 2 ** 19.46, 80: 2 ** 27.46, 88: 2 ** 35.46} };
const expectedTries = lock => TRIES[lock.tagged ? 'tags' : 'pins'][lock.bits];
const ROOM = 6;
const nonceRoom = lock => lock.bits === 0 ? LTN : Math.ceil(ROOM * expectedTries(lock));   // the test layouts: one whole sequence
function nonceIndex(seq, lt) {              // the nonce's place in the room, or -1 for a nonce that is not of the kind the KEY signs
  const sq = (seq & 0x7fffffff) >>> 0; if (!(seq & SEQBIT) || sq < 1 || lt < LT0 || lt - LT0 >= LTN) return -1;
  return (sq - 1) * LTN + (lt - LT0);
}
const nonceAllowed = (lock, seq, lt) => { const k = nonceIndex(seq, lt); return k >= 0 && k < nonceRoom(lock); };
/* Search nonces opts.from .. opts.to of the room (all of it by default); calls tick(tries) now and then.
   { sol, tries }, and exhausted: true when the part was searched to its end with no spend in it. */
function search(sp, opts = {}) {
  const lock = sp.lock, f = lock.D.indexOf(Math.min(...lock.D)), tab = opts.table || filterTable(lock, lock.D[f]);
  const room = nonceRoom(lock), M48 = 2 ** 48; let tries = 0;
  let k = Math.max(0, opts.from || 0); const end = Math.min(room, opts.to === undefined ? room : opts.to);
  while (k < end) {
    const sq = 1 + Math.floor(k / LTN), off = k % LTN, n = Math.min(LTN - off, end - k);
    sp.seq = (SEQBIT | sq) >>> 0;
    const m1 = midOf(headOf(sp, lock.codes[f], sp.seq)), m0 = midOf(headOf(sp, lock.codes[f + 1], sp.seq));
    for (let lt = LT0 + off; lt < LT0 + off + n; lt++) {
      tries++;
      if ((tries & 0xffff) === 0 && opts.tick && opts.tick(tries) === false) return { sol: null, tries };
      let u = top48(m0, lt) - top48(m1, lt); if (u < 0) u += M48;
      let d = u * 2; if (d >= M48) d -= M48;
      let lo = 0, hi = tab.lo.length - 1, j = -1;
      while (lo <= hi) { const mid = (lo + hi) >> 1; if (tab.lo[mid] <= d) { j = mid; lo = mid + 1; } else hi = mid - 1; }
      if (j < 0 || d > tab.hi[j]) continue;
      sp.locktime = lt;
      const sol = exactCheck(sp); if (sol) return { sol, tries };
    }
    k += n;
  }
  return { sol: null, tries, exhausted: true };
}
/* The deposit (audit F1, 6 Dec 2026): the KEY takes the amount only from the deposit transaction itself,
   proven by its txid (the same check as its PSBT signing). readTx: txid (internal order) and outputs. */
function readTx(tx) {
  let k = 4; const need = n => { if (k + n > tx.length) throw new Error('The deposit transaction is cut short'); };
  const vi = () => { need(1); const v = tx[k++]; if (v < 0xfd) return v; const w = v === 0xfd ? 2 : v === 0xfe ? 4 : 8; need(w);
    let x = 0; for (let i = w - 1; i >= 0; i--) x = x * 256 + tx[k + i]; k += w; return x; };
  need(2); const segwit = tx[4] === 0 && tx[5] === 1; if (segwit) k = 6; const body0 = k;
  const nin = vi(); if (!nin) throw new Error('Not a transaction');
  for (let i = 0; i < nin; i++) { need(36); k += 36; const l = vi(); need(l + 4); k += l + 4; }
  const nout = vi(), outs = []; if (!nout) throw new Error('Not a transaction');
  for (let i = 0; i < nout; i++) { need(8); const v = rd64(tx, k); k += 8; const l = vi(); need(l); outs.push([v, tx.slice(k, k + l)]); k += l; }
  const body1 = k;
  if (segwit) for (let i = 0; i < nin; i++) { const m = vi(); for (let j = 0; j < m; j++) { const l = vi(); need(l); k += l; } }
  need(4); if (k + 4 !== tx.length) throw new Error('Extra bytes after the deposit transaction');
  const plain = cat(tx.subarray(0, 4), tx.subarray(body0, body1), tx.subarray(k, k + 4));
  return { txid: sha256d(plain), outs, plain };
}
/* The deposit transaction without its witnesses (10 Dec 2026): the same txid and outputs, which is all the KEY's check
   uses (src/pqv_req.h: "witness or not"). A vault's change arrives in a vault spend, whose witness (the openings) is
   some 4,000 bytes, more than the KEY reads; without it the transaction is a few hundred. */
const slimTx = tx => readTx(tx).plain;
/* the tags' entries of a solution of a lock with tags: found again from its entries, the same each time */
function tagsOf(sol) { const t = tagSolve(sol.map(x => x[0])); if (!t) throw new Error('the tags of this solution cannot be met'); return t; }
function request(sp, sol, prevTx, keyfirst) {   // prevTx given: FVPS v2, what the KEY accepts; else v1 (what its G0 is handed). keyfirst: v3 (docs 13)
  const L = sp.lock;
  if (keyfirst && !prevTx) throw new Error('a KEY-first (v3) request carries the deposit transaction');
  if (prevTx) { const t = readTx(prevTx); if (!eq(t.txid, sp.prev)) throw new Error('The deposit transaction is not the one spent'); }
  const ver = keyfirst ? 3 : (prevTx ? 2 : 1);
  const v1 = cat(new TextEncoder().encode('FVPS'), new Uint8Array([ver, L.level]), u32le(L.index), L.program, sp.prev,
    u32le(sp.vout), u64le(sp.amount), u32le(sp.seq), u32le(sp.locktime), new Uint8Array([sp.outputs.length]),
    ...sp.outputs.map(([v, s]) => cat(u64le(v), new Uint8Array([s.length]), s)),
    new Uint8Array(sol.flatMap(([j, e]) => [j, e === 1 ? 0 : 1])), new Uint8Array(L.tagged ? tagsOf(sol) : []));
  return prevTx ? cat(v1, new Uint8Array([prevTx.length & 255, prevTx.length >> 8]), prevTx) : v1;
}
/* The strong option: the KEY first, with change (docs/PQSB_SPLIT.md 13). The KEY is shown the payment and the
   owner approves it, then the KEY draws a uniform nonce it carries in an OP_RETURN output, before any search. So
   the phone cannot change the payment or predict the nonce, and a spend may carry change: into a new quantum-safe
   vault (the default) or to an ordinary address (with a warning). */
const NONCE_LEN = 32, CHANGE_NONE = 0, CHANGE_VAULT = 1, CHANGE_ADDR = 2;
const opreturn = nonce => [0n, cat(new Uint8Array([0x6a, 0x20]), nonce)];
const keyfirstOutputs = (recipients, nonce, change) => change ? [...recipients, change, opreturn(nonce)] : [...recipients, opreturn(nonce)];
function approveRequest(lock, prev, vout, amount, recipients, prevTx, change, changeAmount, changeSpk) {   // FVPN v1
  if (!lock.strong) throw new Error('Only a strong vault has its payment approved first'); if (recipients.length !== 1) throw new Error('One recipient');
  const t = readTx(prevTx); if (!eq(t.txid, prev)) throw new Error('The deposit transaction is not the one spent');
  let b = cat(new TextEncoder().encode('FVPN'), new Uint8Array([1, lock.level]), u32le(lock.index), lock.program,
    prev, u32le(vout), u64le(BigInt(amount)), new Uint8Array([recipients.length]),
    ...recipients.map(([v, s]) => cat(u64le(BigInt(v)), new Uint8Array([s.length]), s)), new Uint8Array([change]));
  if (change !== CHANGE_NONE) { b = cat(b, u64le(BigInt(changeAmount))); if (change === CHANGE_ADDR) b = cat(b, new Uint8Array([changeSpk.length]), changeSpk); }
  return cat(b, new Uint8Array([prevTx.length & 255, prevTx.length >> 8]), prevTx);
}
function parseNonceReply(b) {                // FVNR v1: the nonce, and the change vault's FVPL when change goes into a new vault
  if (new TextDecoder().decode(b.subarray(0, 4)) !== 'FVNR' || b[4] !== 1) throw new Error('not an FVNR reply');
  const nonce = b.slice(5, 5 + NONCE_LEN), change = b[5 + NONCE_LEN]; let k = 6 + NONCE_LEN, lockBlob = null;
  if (change === CHANGE_VAULT) { const ln = b[k] | b[k + 1] << 8; lockBlob = b.slice(k + 2, k + 2 + ln); k += 2 + ln; }
  return { nonce, change, lockBlob };
}
/* Search on another computer (7 Dec 2026, docs/PQSB_SPLIT.md 4.7). The phone hands the search, and only the
   search, to a computer: FVSJ, the job, is what search() needs (the public lock and the payment); FVSR, the
   answer, is the nonce and the picks. The phone checks the answer itself (checkSearchAnswer) before it makes
   the request; nothing in it is trusted, and the KEY checks everything again.
     FVSJ v1: "FVSJ" | 1 | lock length u16 LE | FVPL | prev txid 32 (internal order) | prev vout u32 LE |
              amount u64 LE | n_out u8 | n_out x (value u64 LE | script length u8 | script)
     FVSR v1: "FVSR" | 1 | program, first 4 bytes | sequence u32 LE | locktime u32 LE | H x (entry u8 | sign u8: 0 is +, 1 is -)
              H is 9 with pins, 8 with tags. The tags are not in it: the phone finds them again from the entries. */
function jobBytes(fvpl, sp) {
  return cat(new TextEncoder().encode('FVSJ'), new Uint8Array([1, fvpl.length & 255, fvpl.length >> 8]), fvpl, sp.prev, u32le(sp.vout), u64le(sp.amount),
    new Uint8Array([sp.outputs.length]), ...sp.outputs.map(([v, s]) => cat(u64le(v), new Uint8Array([s.length]), s)));
}
function readJob(b) {
  const bad = () => { throw new Error('Not a Favilla search job'); };
  if (b.length < 8 || new TextDecoder().decode(b.subarray(0, 4)) !== 'FVSJ') bad();
  if (b[4] !== 1) throw new Error('A search job of a newer version: update this page');
  const ln = b[5] | b[6] << 8; let k = 7 + ln; if (b.length < k + 32 + 4 + 8 + 1) bad();
  const fvpl = b.slice(7, k), lock = parseLock(fvpl);
  const prev = b.slice(k, k + 32); k += 32; const vout = rd32(b, k); k += 4; const amount = rd64(b, k); k += 8;
  const n = b[k++]; if (n < 1 || n > 4) bad(); const outs = [];
  for (let i = 0; i < n; i++) { if (k + 9 > b.length) bad(); const v = rd64(b, k); k += 8; const sl = b[k++]; if (sl > 34 || k + sl > b.length) bad(); outs.push([v, b.slice(k, k + sl)]); k += sl; }
  if (k !== b.length) bad();
  let sum = 0n; for (const [v] of outs) sum += v; if (sum > amount) throw new Error('The job pays out more than the vault holds');
  return { fvpl, lock, sp: makeSpend(lock, prev, vout, amount, outs) };
}
function answerBytes(sp, sol) {
  return cat(new TextEncoder().encode('FVSR'), new Uint8Array([1]), sp.lock.program.subarray(0, 4), u32le(sp.seq), u32le(sp.locktime), new Uint8Array(sol.flatMap(([j, e]) => [j, e === 1 ? 0 : 1])));
}
/* The answer against this phone's own spend: the vault, the time-lock rule, and the picks the nonce really gives. */
function checkSearchAnswer(sp, b) {
  const H = sp.lock.h, NUM = sp.lock.n;
  if (b.length !== 17 + 2 * H || new TextDecoder().decode(b.subarray(0, 4)) !== 'FVSR') throw new Error('Not a Favilla search answer');
  if (b[4] !== 1) throw new Error('A search answer of a newer version: update this page');
  if (!eq(b.subarray(5, 9), sp.lock.program.subarray(0, 4))) throw new Error('This answer is for another vault');
  const seq = rd32(b, 9), lt = rd32(b, 13);
  if (!(seq & SEQBIT) || lt < LT0 || lt - LT0 >= LTN) throw new Error('This answer would time-lock the spend: refused');
  if (!nonceAllowed(sp.lock, seq, lt)) throw new Error('This answer is from outside the room this page searches in, which would leave a searcher a choice of answers: refused');
  const sol = []; for (let i = 0; i < H; i++) { const j = b[17 + 2 * i], s = b[18 + 2 * i]; if (j >= NUM || s > 1) throw new Error('Not a Favilla search answer'); sol.push([j, s ? -1 : 1]); }
  const s0 = sp.seq, l0 = sp.locktime; sp.seq = seq >>> 0; sp.locktime = lt;
  const mine = exactCheck(sp); sp.seq = s0; sp.locktime = l0;
  if (!mine) throw new Error('This answer does not open the vault for this payment (another payment or fee?)');
  if (JSON.stringify(mine) !== JSON.stringify(sol)) throw new Error('This answer\'s picks are not the ones its nonce gives');
  return { sol, seq: seq >>> 0, lt };
}
/* An animated UR the KEY reads (src/ur_psbt.h): plain parts only, at most 32, the message (CBOR) at most 4,095 bytes. */
const UR_KEY_MAX = 4095, UR_KEY_PARTS = 32;
function urParts(payload, frag = 150) {
  const msg = cborBstr(payload); if (msg.length > UR_KEY_MAX) throw new Error('Too big for the KEY to read: ' + msg.length + ' bytes, at most ' + UR_KEY_MAX);
  frag = Math.max(frag, Math.ceil(msg.length / UR_KEY_PARTS));
  const n = Math.ceil(msg.length / frag), fl = Math.ceil(msg.length / n), ck = crc32(msg), out = [];
  const cu = v => v < 24 ? [v] : v < 256 ? [24, v] : v < 65536 ? [25, v >> 8, v & 255] : [26, v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
  for (let i = 0; i < n; i++) { const fr = new Uint8Array(fl); fr.set(msg.subarray(i * fl, Math.min(msg.length, (i + 1) * fl)));
    const h = cu(fl); h[0] |= 0x40;
    out.push(`UR:BYTES/${i + 1}-${n}/` + bwEncode(new Uint8Array([0x85, ...cu(i + 1), ...cu(n), ...cu(msg.length), ...cu(ck >>> 0), ...h, ...fr])).toUpperCase()); }
  return out;
}

/* ---------- secp256k1, for the checks only */
const G = [0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n];
const pmod = a => mod(a, FP);
function inv(a, m) { let [x, y, u, v] = [mod(a, m), m, 1n, 0n]; while (x) { const q = y / x; [x, y] = [y - q * x, x]; [u, v] = [v - q * u, u]; } return mod(v, m); }
function jAdd(p, q) {                    // Jacobian
  if (!p) return q; if (!q) return p;
  const [X1, Y1, Z1] = p, [X2, Y2, Z2] = q, Z1s = pmod(Z1 * Z1), Z2s = pmod(Z2 * Z2);
  const U1 = pmod(X1 * Z2s), U2 = pmod(X2 * Z1s), S1 = pmod(Y1 * Z2s * Z2), S2 = pmod(Y2 * Z1s * Z1);
  if (U1 === U2) return S1 === S2 ? jDbl(p) : null;
  const Hh = pmod(U2 - U1), R = pmod(S2 - S1), H2 = pmod(Hh * Hh), H3 = pmod(H2 * Hh), X3 = pmod(R * R - H3 - 2n * U1 * H2);
  return [X3, pmod(R * (U1 * H2 - X3) - S1 * H3), pmod(Hh * Z1 * Z2)];
}
function jDbl(p) { if (!p) return null; const [X, Y, Z] = p; if (!Y) return null; const S = pmod(4n * X * Y * Y), M = pmod(3n * X * X), X3 = pmod(M * M - 2n * S); return [X3, pmod(M * (S - X3) - 8n * Y ** 4n), pmod(2n * Y * Z)]; }
function jMul(k, p) { let r = null, q = [p[0], p[1], 1n]; while (k > 0n) { if (k & 1n) r = jAdd(r, q); q = jDbl(q); k >>= 1n; } return r; }
function affine(p) { if (!p) return null; const zi = inv(p[2], FP), z2 = pmod(zi * zi); return [pmod(p[0] * z2), pmod(p[1] * z2 * zi)]; }
function liftPub(b) { if (b.length !== 33 || (b[0] !== 2 && b[0] !== 3)) return null; const x = toBig(b.subarray(1)); let y = 1n, base = pmod(x ** 3n + 7n), e = (FP + 1n) / 4n; while (e) { if (e & 1n) y = pmod(y * base); base = pmod(base * base); e >>= 1n; } if (pmod(y * y) !== pmod(x ** 3n + 7n)) return null; if ((y & 1n) !== BigInt(b[0] & 1)) y = FP - y; return [x, y]; }
function parseDer(sig) {                  // strict DER with type ALL -> [r, s]
  const n = sig.length; if (n < 9 || n > 73 || sig[0] !== 0x30 || sig[1] !== n - 3 || sig[n - 1] !== 1 || sig[2] !== 2) return null;
  const lr = sig[3], ls = sig[5 + lr]; if (sig[4 + lr] !== 2 || lr + ls + 7 !== n) return null;
  return [toBig(sig.subarray(4, 4 + lr)), toBig(sig.subarray(6 + lr, 6 + lr + ls))];
}
function ecdsaVerify(pub, z, sig) {
  const rs = parseDer(sig), Q = liftPub(pub); if (!rs || !Q) return false; const [r, s] = rs;
  if (r <= 0n || r >= N || s <= 0n || s > N / 2n) return false;
  const w = inv(s, N), X = affine(jAdd(jMul(mod(z * w), G), jMul(mod(r * w), Q)));
  return !!X && mod(X[0]) === r;
}

/* ---------- the KEY's answer, checked, and the transaction */
function readAnswer(b) {
  if (String.fromCharCode(...b.subarray(0, 4)) !== 'FVPW' || b[4] !== 1) throw new Error('not openings (FVPW v1)');
  const items = []; let k = 6; for (let i = 0; i < b[5]; i++) { const n = b[k]; items.push(b.slice(k + 1, k + 1 + n)); k += 1 + n; }
  if (k !== b.length) throw new Error('trailing bytes'); return items;
}
function checkAndBuild(sp, sol, answer) {
  const L = sp.lock, items = readAnswer(answer), z = digests(sp), problems = [], H = L.h, K = L.tagged ? 0 : 4;
  if (items.length !== 1 + H * 5 + (L.tagged ? TG : K)) throw new Error('wrong number of items');
  let idx, tags, k = 1;
  if (L.tagged) {
    const ent = sol.map(x => x[0]); tags = tagsOf(sol); idx = tagRun(ent, tags); if (!idx) throw new Error('tags not met');
    if (tagArrangements(ent, tags) > TCAP) throw new Error('this spend would leave a forger more than the cap of arrangements');
    for (let g = 0; g < TG; g++) { const t = items[k++]; if (t.length !== 32 || !eq(ripemd160(t), L.coms[tags[g]])) problems.push('group ' + 'ABC'[g] + ': the tag is not this vault\'s'); }
  } else { const p = picks(sol.map(x => x[0])); if (!p) throw new Error('pins not met'); [idx, tags] = p; }
  const groups = [];
  for (let i = H - 1; i >= 0; i--) { const g = {}; if (i < K) g.tag = items[k++]; g.T = items[k++]; g.A = items[k++]; g.S = items[k++]; g.B = items[k++]; g.idx = items[k++]; groups[i] = g; }
  for (let i = 0; i < H; i++) {
    const g = groups[i], j = sol[i][0], z1 = z[i], z0 = z[i + 1];
    if (!eq(hash160(g.S), L.coms[j])) problems.push('position ' + i + ': the opening is not this vault\'s');
    if (g.T.length !== L.D[i]) problems.push('position ' + i + ': T has the wrong length');
    if ((g.idx.length ? g.idx[0] : 0) !== idx[i]) problems.push('position ' + i + ': index');
    if (i < K && !eq(ripemd160(g.tag), L.coms[tags[i]])) problems.push('position ' + i + ': pin tag');
    if (!ecdsaVerify(g.A, z1, g.S) || !ecdsaVerify(g.B, z1, g.T) || !ecdsaVerify(g.B, z0, g.S) || !ecdsaVerify(g.A, z0, g.T)) problems.push('position ' + i + ': signature checks');
  }
  if (!ecdsaVerify(L.pub, z[H], items[0])) problems.push('co-signature');
  const wit = items.concat([L.script]);
  const tx = cat(u32le(2), new Uint8Array([0, 1, 1]), sp.prev, u32le(sp.vout), new Uint8Array([0]), u32le(sp.seq),
    new Uint8Array([sp.outputs.length]), outsBytes(sp), varint(wit.length), ...wit.map(x => cat(varint(x.length), x)), u32le(sp.locktime));
  const base = cat(u32le(2), new Uint8Array([1]), sp.prev, u32le(sp.vout), new Uint8Array([0]), u32le(sp.seq), new Uint8Array([sp.outputs.length]), outsBytes(sp), u32le(sp.locktime));
  const vsize = Math.ceil((3 * base.length + tx.length) / 4), txid = hex(sha256d(base).reverse());
  return { tx, txid, vsize, problems };
}
if (typeof module !== 'undefined') module.exports = { zeroRisk, expectedTries, nonceRoom, nonceIndex, nonceAllowed, ROOM, tagSolve, tagRun, tagArrangements, TEV, readTx, slimTx, urParts, UR_KEY_MAX, chooseFragments, bwEncode, crc32, cborBstr, hex, unhex, sha256, sha256d, ripemd160, hash160, segwitAddr, addrToSpk, urEncodeBytes, URCollector, bwDecode, parseLock, makeSpend, search, exactCheck, request, checkAndBuild, digests, filterTable, LT0, LTN, SEQBIT, N, jobBytes, readJob, answerBytes, checkSearchAnswer, opreturn, keyfirstOutputs, approveRequest, parseNonceReply, NONCE_LEN, CHANGE_NONE, CHANGE_VAULT, CHANGE_ADDR };
