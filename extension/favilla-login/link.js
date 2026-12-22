// link.js - the Favilla browser link (firmware issue #136, 21 Dec 2026).
// A computer the KEY is not plugged into: the extension shows a QR, the phone
// app scans it and asks the KEY, and the answer comes back to this browser
// encrypted, over Nostr relays. The bytes are in docs/BROWSER_LINK.md; the apps
// are held to extension/link_vectors.json. Pure functions: no DOM, no network,
// no storage. Needs nostr.js (FavillaNostr) loaded first.
(function (root) {
  'use strict';
  var N = root.FavillaNostr;
  var KIND = 28333, QR_TTL = 120, SKEW = 30, SESSION_TTL = 300;
  var APP = 'favilla:link?', WEB = 'https://favillakey.io/link/#';   // the app's own scanner; the phone's camera
  var OPS = { NEW: 1, CHANGE: 2, FILL: 3, PAGES: 4 };
  var ASKS = ['user', 'login', 'code', 'new', 'change'], MAX_ASKS = 8;
  var te = new TextEncoder();
  var PLAIN = /^[\x20-\x7E]*$/, RELAY = /^[a-z0-9]([a-z0-9.-]{0,98}[a-z0-9])?(:\d{1,5})?$/;
  var WHY = ['declined', 'locked', 'busy', 'timeout', 'no-login', 'not-vault', 'error'];

  function b64u(bytes) { var s = ''; for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function ub64u(s) { if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('bad base64'); s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; var r = atob(s), o = new Uint8Array(r.length); for (var i = 0; i < r.length; i++) o[i] = r.charCodeAt(i); return o; }
  function concat() { var n = 0, i; for (i = 0; i < arguments.length; i++) n += arguments[i].length; var o = new Uint8Array(n), p = 0; for (i = 0; i < arguments.length; i++) { o.set(arguments[i], p); p += arguments[i].length; } return o; }

  // What the browser key signs: every field of the QR, one per line.
  function qrDigest(f) {
    return N.sha256(te.encode(['favilla-link-1', f.op, f.b, f.e, f.t, f.relays.join(','), f.name, f.site, f.user].join('\n')));
  }
  function checkFields(f) {
    if ([1, 2, 3, 4].indexOf(f.op) < 0) throw new Error('bad op');
    if (!/^[0-9a-f]{64}$/.test(f.b) || !/^[0-9a-f]{64}$/.test(f.e)) throw new Error('bad key');
    if (!Number.isInteger(f.t) || f.t < 1700000000 || f.t > 4102444800) throw new Error('bad time');
    if (!Array.isArray(f.relays) || f.relays.length < 1 || f.relays.length > 4) throw new Error('bad relays');
    f.relays.forEach(function (r) { if (typeof r !== 'string' || !RELAY.test(r)) throw new Error('bad relay'); });
    if (typeof f.site !== 'string' || !f.site.trim() || f.site.length > 100 || !PLAIN.test(f.site)) throw new Error('bad site');
    if (typeof f.user !== 'string' || f.user.length > 100 || !PLAIN.test(f.user)) throw new Error('bad user');
    if (typeof f.name !== 'string' || f.name.length > 40 || !PLAIN.test(f.name)) throw new Error('bad name');
    return f;
  }

  // Extension: a QR for one session. bsk = this browser's long-term key (32 bytes),
  // esk = a fresh key for this session. aux is for test vectors only.
  function makeQr(o) {
    var f = checkFields({ op: o.op, b: N.getPublicKey(o.bsk), e: N.getPublicKey(o.esk), t: o.now, relays: o.relays, name: o.name || '', site: o.site, user: o.user || '' });
    var sig = o.aux ? N.schnorr.sign(qrDigest(f), o.bsk, o.aux) : N.schnorr.sign(qrDigest(f), o.bsk);
    var uri = 'favilla:link?v=1&o=' + f.op + '&b=' + b64u(N.hexToBytes(f.b)) + '&e=' + b64u(N.hexToBytes(f.e)) + '&t=' + f.t +
      '&r=' + f.relays.join(',') + (f.name ? '&n=' + encodeURIComponent(f.name) : '') + '&s=' + encodeURIComponent(f.site) +
      (f.user ? '&u=' + encodeURIComponent(f.user) : '') + '&g=' + b64u(sig);
    return { uri: uri, fields: f };
  }

  // Phone app (reference): read and check a QR. Throws unless every check passes.
  function readQr(uri, now) {
    var pre = typeof uri === 'string' && uri.length <= 1200 ? [APP, WEB].filter(function (p) { return uri.indexOf(p) === 0; })[0] : null;
    if (!pre) throw new Error('not a link QR');
    var q = {}, seen = 0;
    uri.slice(pre.length).split('&').forEach(function (kv) {
      var i = kv.indexOf('='); if (i < 1) throw new Error('bad field');
      var k = kv.slice(0, i); if (Object.prototype.hasOwnProperty.call(q, k)) throw new Error('field twice');
      if ('vobetrnsug'.indexOf(k) < 0 || k.length !== 1) throw new Error('unknown field');
      q[k] = kv.slice(i + 1); seen++;
    });
    if (q.v !== '1') throw new Error('unknown version');
    if (!/^[1-4]$/.test(q.o || '') || !/^\d{10}$/.test(q.t || '')) throw new Error('bad field');
    var b = ub64u(q.b || ''), e = ub64u(q.e || ''), g = ub64u(q.g || '');
    if (b.length !== 32 || e.length !== 32 || g.length !== 64) throw new Error('bad key');
    var dec = function (s) { try { return decodeURIComponent(s || ''); } catch (x) { throw new Error('bad text'); } };
    var f = checkFields({ op: +q.o, b: N.bytesToHex(b), e: N.bytesToHex(e), t: +q.t, relays: (q.r || '').split(','), name: dec(q.n), site: dec(q.s), user: dec(q.u) });
    var ok = false; try { ok = N.schnorr.verify(g, qrDigest(f), b); } catch (x) { ok = false; }
    if (!ok) throw new Error('bad signature');
    if (now < f.t - SKEW) throw new Error('from the future');
    if (now > f.t + QR_TTL) throw new Error('expired');
    return f;
  }

  // The six digits both screens show: over the browser key, the session key and the phone's key.
  function code(bHex, eHex, pHex) {
    var h = N.sha256(concat(te.encode('FAVILLA-LINK-CODE-1'), N.hexToBytes(bHex), N.hexToBytes(eHex), N.hexToBytes(pHex)));
    var n = ((h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]) >>> 0;
    return String(n % 1000000).padStart(6, '0');
  }

  // One message: a kind 28333 event from sk to toHex, the JSON body NIP-44 v2 encrypted.
  function seal(sk, toHex, body, now, nonce) {
    var key = N.nip44.v2.utils.getConversationKey(sk, toHex);
    var content = nonce ? N.nip44.v2.encrypt(JSON.stringify(body), key, nonce) : N.nip44.v2.encrypt(JSON.stringify(body), key);
    return N.finalizeEvent({ kind: KIND, created_at: now, tags: [['p', toHex]], content: content }, sk);
  }
  // Open one addressed to sk. Returns { from, body } or throws.
  function open(sk, ev) {
    if (!ev || ev.kind !== KIND || typeof ev.content !== 'string' || ev.content.length > 8192) throw new Error('not a link message');
    var me = N.getPublicKey(sk);
    if (!Array.isArray(ev.tags) || ev.tags.length !== 1 || ev.tags[0].length !== 2 || ev.tags[0][0] !== 'p' || ev.tags[0][1] !== me) throw new Error('not for this session');
    var copy = { id: ev.id, pubkey: ev.pubkey, created_at: ev.created_at, kind: ev.kind, tags: ev.tags, content: ev.content, sig: ev.sig };
    if (!N.verifyEvent(copy)) throw new Error('bad event signature');
    var body = JSON.parse(N.nip44.v2.decrypt(ev.content, N.nip44.v2.utils.getConversationKey(sk, ev.pubkey)));
    if (!body || typeof body !== 'object' || Array.isArray(body) || typeof body.t !== 'string') throw new Error('bad body');
    return { from: ev.pubkey, at: ev.created_at, body: body };
  }

  // The extension's side of one session, as a small state machine with no I/O.
  // feed(event, now) returns what to do: {show:'code',code}, {fill:{user,password}},
  // {failed:why}, or null to ignore. A session takes one hello and one result, from one phone.
  function session(esk, fields) {
    var phone = null, done = false, ePub = N.getPublicKey(esk);
    return {
      pub: ePub,
      filter: function () { return { kinds: [KIND], '#p': [ePub], since: fields.t - 60 }; },
      expired: function (now) { return now > fields.t + SESSION_TTL; },
      phone: function () { return phone; },
      feed: function (ev, now) {
        if (done || now > fields.t + SESSION_TTL) return null;
        var m; try { m = open(esk, ev); } catch (x) { return null; }
        if (m.at < fields.t - 60 || m.at > fields.t + SESSION_TTL + 60) return null;
        var b = m.body;
        if (b.t === 'hello') {
          if (phone || b.v !== 1) return null;
          if (b.n !== undefined && (typeof b.n !== 'string' || b.n.length > 40 || !PLAIN.test(b.n))) return null;
          phone = m.from;
          return { show: 'code', code: code(fields.b, fields.e, phone), name: b.n || '' };
        }
        if (b.t === 'result') {
          if (!phone || m.from !== phone) return null;
          done = true;
          if (b.ok !== true) return { failed: WHY.indexOf(b.why) >= 0 ? b.why : 'error' };
          if (typeof b.p !== 'string' || !b.p.length || b.p.length > 200) return { failed: 'error' };
          if (b.u !== undefined && (typeof b.u !== 'string' || b.u.length > 100)) return { failed: 'error' };
          if (b.c !== undefined && (typeof b.c !== 'string' || !b.c.length || b.c.length > 200)) return { failed: 'error' };
          var fill = { user: b.u === undefined ? fields.user : b.u, password: b.p };
          if (b.c !== undefined) fill.current = b.c;   // a change of password: the one the site still has
          return { fill: fill };
        }
        return null;
      },
      // the answer back, so the phone can say "Filled"
      done: function (filled, now) { return phone ? seal(esk, phone, { t: 'done', filled: filled | 0 }, now) : null; }
    };
  }

  // Op 4: one scan for a sign-in that runs over several pages, as the KEY does over USB. The
  // browser asks for one page's boxes at a time and the KEY's ENTER answers each. Nothing is
  // held between pages but this session's key. The same shape as session(): no I/O.
  function text(v, max) { return typeof v === 'string' && v.length > 0 && v.length <= max; }
  function pages(esk, fields) {
    var phone = null, over = false, n = 0, open1 = null, ePub = N.getPublicKey(esk), late = function (now) { return now > fields.t + SESSION_TTL; };
    return {
      pub: ePub,
      expired: late,
      over: function () { return over; },
      phone: function () { return phone; },
      waiting: function () { return open1 ? open1.w : null; },
      drop: function () { open1 = null; },   // given up on: a late answer to it is ignored
      // the event asking for this page's boxes, or null: before the hello, with one still open, after 8, or when over
      ask: function (w, user, now) {
        if (over || !phone || open1 || n >= MAX_ASKS || late(now) || ASKS.indexOf(w) < 0) return null;
        if (user && (user.length > 100 || !PLAIN.test(user))) user = '';
        if (w === 'new' && !user) return null;
        open1 = { i: ++n, w: w };
        var b = { t: 'ask', i: n, w: w }; if (user) b.u = user;
        return seal(esk, phone, b, now);
      },
      feed: function (ev, now) {
        if (over || late(now)) return null;
        var m; try { m = open(esk, ev); } catch (x) { return null; }
        if (m.at < fields.t - 60 || m.at > fields.t + SESSION_TTL + 60) return null;
        var b = m.body;
        if (b.t === 'hello') {
          if (phone || b.v !== 1) return null;
          if (b.n !== undefined && (typeof b.n !== 'string' || b.n.length > 40 || !PLAIN.test(b.n))) return null;
          phone = m.from;
          return { show: 'code', code: code(fields.b, fields.e, phone), name: b.n || '' };
        }
        if (!phone || m.from !== phone) return null;
        if (b.t === 'end') { over = true; open1 = null; return { ended: true }; }
        if (b.t !== 'got' || !open1 || b.i !== open1.i) return null;
        var a = open1; open1 = null;
        if (b.ok !== true) return { i: a.i, w: a.w, failed: WHY.indexOf(b.why) >= 0 ? b.why : 'error' };
        var bad = { i: a.i, w: a.w, failed: 'error' }, g = { i: a.i, w: a.w };
        // each answer carries what its page asked for and nothing more
        var may = { user: ['u'], login: ['p', 'u'], code: ['o'], 'new': ['p'], change: ['p', 'c', 'u'] }[a.w];
        for (var k in b) if (['t', 'i', 'ok'].indexOf(k) < 0 && may.indexOf(k) < 0) return bad;
        if (!text(b[may[0]], a.w === 'user' ? 100 : 200)) return bad;
        if (b.u !== undefined) { if (!text(b.u, 100)) return bad; g.user = b.u; }
        if (b.c !== undefined) { if (!text(b.c, 200)) return bad; g.current = b.c; }
        if (a.w === 'code') { if (!/^\d{6,8}$/.test(b.o)) return bad; g.code = b.o; }
        if (b.p !== undefined) g.password = b.p;
        return { fill: g };
      },
      done: function (i, filled, now) { return phone && !over ? seal(esk, phone, { t: 'done', i: i, filled: filled | 0 }, now) : null; },
      end: function (now) { if (over) return null; over = true; open1 = null; return phone ? seal(esk, phone, { t: 'end' }, now) : null; }
    };
  }

  root.FavillaLink = { pages: pages, ASKS: ASKS, MAX_ASKS: MAX_ASKS,  RELAY: RELAY, KIND: KIND, QR_TTL: QR_TTL, SESSION_TTL: SESSION_TTL, OPS: OPS, WHY: WHY, makeQr: makeQr, readQr: readQr, code: code, seal: seal, open: open, session: session, b64u: b64u, ub64u: ub64u };
})(typeof self !== 'undefined' ? self : globalThis);
