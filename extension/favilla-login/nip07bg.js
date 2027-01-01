// nip07bg.js - Nostr for websites over USB (issue #185, KEY 11jl), the extension's side. Part of the service worker.
// Each website is one NIP-46 app of the KEY: it has a key of its own here (storage.local, the extension's pages only),
// and the KEY lets it in with ENTER, keeps it in its list, and applies its own rules (Auto or Manual, messages on or
// off). One thing at a time. What the KEY signs is checked before the page gets it.
(function(root){
  'use strict';
  var F = root.FavillaChan, D = root.FavillaDev, N = root.FavillaNostr, C = F.C;
  var HEX = /^[0-9a-f]{64}$/, enc = new TextEncoder(), dec = new TextDecoder();
  var PART = 440, EVENT_MAX = 32768, ASK_MS = 100000, OTHER_MS = 30000, PRESS_MS = 2600, POLL_MS = 250;
  var AUTH_MAX = 10, AUTH_WAIT_MS = 30000;   // relay sign-ins waiting for one site, and for how long
  var LONE_MAX = 6, LONE_MS = 60000;          // and when a site sends them one at a time: how many in a minute
  var ACT_MAX = 20, MSG_MAX = 60, OFF_MS = 15000;   // what a person did, messages to read; how long a KEY's "messages are off" is taken as said
  var T = { poll: POLL_MS, press: PRESS_MS, auth: AUTH_WAIT_MS, lone: LONE_MS, off: OFF_MS };   // the tests shorten these
  var DROP_UNPAIRED = 1, DROP_UNAUTHORISED = 2;
  var FOLD = { ASKING: 0, DONE: 1, REFUSED: 2, TIMEOUT: 3 };
  function Say(text, quiet){ this.text = text; this.quiet = !!quiet; }   // what the owner and the page are told
  function sleep(ms){ return new Promise(function(r){ setTimeout(r, ms); }); }
  function hostOf(url){ try { var u = new URL(url); return u.protocol === 'https:' || u.hostname === 'localhost' || u.hostname === '127.0.0.1' ? u.host.replace(/^www\./i, '').toLowerCase() : ''; } catch(e){ return ''; } }
  // the KEY shows 23 characters: of a longer name the END, which is the part that says whose site it is
  function label(host){ return host.length <= 23 ? host : '..' + host.slice(-21); }

  // ---- the sites -----------------------------------------------------------------
  function sites(){ return chrome.storage.local.get('nsites').then(function(v){ return v.nsites && typeof v.nsites === 'object' ? v.nsites : {}; }); }
  function site(host){ return sites().then(function(s){ return Object.prototype.hasOwnProperty.call(s, host) ? s[host] : null; }); }
  function setSite(host, v){ return sites().then(function(s){ if(v) s[host] = v; else delete s[host]; return chrome.storage.local.set({ nsites: s }); }); }

  // ---- the KEY -------------------------------------------------------------------
  var USB = 'If it is in Wi-Fi mode it cannot hear the cable. On your KEY, in NOSTR mode: Settings, Network, Change mode, Bluetooth.';
  var WHY = { 4: 'Your KEY is not in NOSTR mode. Restart it and choose NOSTR.', 5: 'Enter the NOSTR PIN on your KEY, then try again.', 6: 'Your KEY is busy. Finish what is on its screen, then try again.',
              7: 'Your KEY needs newer firmware for Nostr websites.', 8: 'This browser is not paired with that KEY. Pair it in Settings.', 9: 'Out of step with your KEY. Unpair and pair again in Settings.',
              12: 'Your KEY already has 16 apps and websites. Remove one on the KEY: NOSTR, Apps.' };
  function no(st){ return new Say(WHY[st] || 'Your KEY said no (' + st + ').'); }
  async function req(cmd, body, ms){
    var r = await D.request(cmd, body, ms || 6000);
    if(r.plain || r.type === C.R_ERR) throw no(r.status);
    return r;
  }
  async function ack(cmd, body){ var r = await req(cmd, body); if(r.type !== C.R_ACK) throw no(7); return r.status; }
  async function info(){
    if(!await D.getPair()) throw new Say('Pair this browser with your KEY first. Open Settings from the Favilla button.');
    if(!await D.find()) throw new Say('Plug your KEY into this computer, then try again.');
    var t = Math.floor(Date.now() / 1000), b = new Uint8Array(8); for(var i = 7; i >= 0; i--){ b[i] = t & 255; t = Math.floor(t / 256); }
    var r;
    try { r = await req(C.NOSTR_INFO, b); }
    catch(e){ if(e instanceof Say) throw e; throw new Say('Your KEY did not answer. ' + USB); }   // Wi-Fi and Bluetooth modes do not listen on the cable
    if(r.type !== C.R_NOSTR_INFO || r.status !== 0) throw no(r.status || 7);
    if(r.body.length < 34) throw no(7);
    return { owner: F.hex(r.body.slice(1, 33)), room: r.body[33] === 1 };
  }
  async function connect(job){
    var i = await info(), sk = N.generateSecretKey(), pub = N.getPublicKey(sk), nm = enc.encode(label(job.host)), sec = enc.encode(F.hex(root.crypto.getRandomValues(new Uint8Array(16))));
    job.asked = true; show(job, { state: 'connect' });
    var st = await ack(C.BUNKER_ACCEPT, F.cat(new Uint8Array([nm.length]), nm, F.unhex(pub), new Uint8Array([sec.length]), sec));
    if(st !== 0) throw no(st);
    for(var end = Date.now() + 95000; Date.now() < end;){
      await sleep(T.poll * 2); if(job.stop) throw new Say('Stopped.', true);
      var r = await req(C.BUNKER_MINT_RESULT, null);
      if(r.type !== C.R_BUNKER_MINT) throw no(r.status);
      if(r.status === FOLD.ASKING) continue;
      if(r.status === FOLD.DONE && r.body.length === 33){
        var s = { sk: F.hex(sk), key: F.hex(r.body.slice(1, 33)), owner: i.owner, at: Date.now() };
        await setSite(job.host, s); return s;
      }
      throw new Say(r.status === FOLD.REFUSED ? 'Declined on your KEY.' : 'Nobody pressed ENTER on the KEY.', true);
    }
    throw new Say('Nobody pressed ENTER on the KEY.', true);
  }
  // one kind 24133 event to the KEY, in parts
  async function put(ev){
    var b = enc.encode(JSON.stringify(ev)); if(b.length > EVENT_MAX) throw new Say('That is too long for your KEY to sign.');
    for(var o = 0; o < b.length; o += PART){
      var st = await ack(C.NIP46, F.cat(new Uint8Array([o & 255, o >> 8, b.length & 255, b.length >> 8]), b.subarray(o, Math.min(o + PART, b.length))));
      if(st !== 0) return st;
    }
    return 0;
  }
  // the replies waiting: { events, drops: [{ id: first 8 bytes in hex, why }] }
  async function collect(){
    var got = [], total = 1, n = 0;
    while(n < total){
      var r = await req(C.NIP46_POLL, new Uint8Array([n & 255, n >> 8]));
      if(r.type === C.R_ACK) throw no(r.status);
      if(r.type !== C.R_NIP46 || r.body.length < 3) throw no(7);
      total = r.body[0] | (r.body[1] << 8); got.push(r.body.slice(2)); n += r.body.length - 2;
    }
    var b = F.cat.apply(null, got), out = { events: [], drops: [] }, o = 2;
    for(var k = 0; k < b[1]; k++){
      var len = b[o] | (b[o + 1] << 8); o += 2;
      try { var m = JSON.parse(dec.decode(b.subarray(o, o + len))); if(Array.isArray(m) && m[0] === 'EVENT') out.events.push(m[m.length - 1]); } catch(e){}
      o += len;
    }
    if(b[0] & 2){ var c = b[o++]; for(var q = 0; q < c; q++, o += 9) out.drops.push({ id: F.hex(b.subarray(o, o + 8)), why: b[o + 8] }); }
    return out;
  }
  async function rpc(job, s, method, params){
    var i = await info(); if(i.owner !== s.owner){ await setSite(job.host, null); return { again: true }; }   // another KEY, or other words on it
    var sk = F.unhex(s.sk), id = F.hex(root.crypto.getRandomValues(new Uint8Array(8))), conv = N.nip44.v2.utils.getConversationKey(sk, s.key);
    var ev = N.finalizeEvent({ kind: 24133, created_at: Math.floor(Date.now() / 1000), tags: [['p', s.key]], content: N.nip44.v2.encrypt(JSON.stringify({ id: id, method: method, params: params }), conv) }, sk);
    var end = Date.now() + (method === 'sign_event' ? ASK_MS : OTHER_MS), t0 = Date.now(), st;
    while((st = await put(ev)) === 6 && Date.now() < end){ if(job.stop) throw new Say('Stopped.', true); await sleep(T.poll * 3); }
    if(st !== 0) throw no(st);
    while(Date.now() < end){
      await sleep(Date.now() - t0 > 6000 ? T.poll * 2 : T.poll);
      if(job.stop) throw new Say('Stopped.', true);
      if(method === 'sign_event' && !job.shown && Date.now() - t0 > T.press) show(job, { state: 'press' });   // the KEY has not signed by itself: it is asking
      var a = await collect();
      for(var k = 0; k < a.events.length; k++){
        var e = a.events[k], m;
        if(!e || e.pubkey !== s.key || e.kind !== 24133) continue;
        try { m = JSON.parse(N.nip44.v2.decrypt(e.content, conv)); } catch(x){ continue; }
        if(!m || m.id !== id) continue;
        if(m.error){
          var off = /messages/i.test(String(m.error)), first = !s.off;   // a site tries over and over: its owner is told once, and the pop-up keeps a line about it
          if(off){ s.off = Date.now(); await setSite(job.host, s); }
          throw new Say(refusal(String(m.error), job.host), off && !first);
        }
        if(s.off && method !== 'sign_event'){ delete s.off; await setSite(job.host, s); }
        return { v: m.result };
      }
      for(k = 0; k < a.drops.length; k++) if(a.drops[k].id === ev.id.slice(0, 16)){
        if(a.drops[k].why === DROP_UNPAIRED || a.drops[k].why === DROP_UNAUTHORISED){ await setSite(job.host, null); return { again: true }; }   // removed on the KEY
        throw new Say('Your KEY could not take that request. Try again.');
      }
    }
    throw new Say(method === 'sign_event' ? 'Nobody pressed ENTER on the KEY.' : 'Your KEY did not answer in time.', method === 'sign_event');
  }
  function refusal(t, host){
    if(/messages/i.test(t)) return 'Private messages are off for this site. Everything else works. To turn them on, on your KEY: NOSTR, Apps, ' + label(host) + ', Messages.';
    if(/reject|declin|denied/i.test(t)) return 'Declined on your KEY.';
    return 'Your KEY said: ' + t.slice(0, 120);
  }

  // ---- what a page may ask --------------------------------------------------------
  function template(e){
    if(!e || typeof e !== 'object' || !Number.isInteger(e.kind) || e.kind < 0 || e.kind > 65535 || typeof e.content !== 'string') return null;
    var at = e.created_at === undefined ? Math.floor(Date.now() / 1000) : e.created_at, tags = e.tags === undefined ? [] : e.tags;
    if(!Number.isInteger(at) || at < 0 || !Array.isArray(tags) || !tags.every(function(t){ return Array.isArray(t) && t.every(function(x){ return typeof x === 'string'; }); })) return null;
    return { kind: e.kind, created_at: at, tags: tags, content: e.content };
  }
  function signed(text, t, owner){   // the KEY's event is the one asked for, whole, and its signature is right
    var e; try { e = typeof text === 'string' ? JSON.parse(text) : text; } catch(x){ return null; }
    if(!e || e.pubkey !== owner || e.kind !== t.kind || e.created_at !== t.created_at || e.content !== t.content || JSON.stringify(e.tags) !== JSON.stringify(t.tags)) return null;
    var out = { id: e.id, pubkey: e.pubkey, created_at: e.created_at, kind: e.kind, tags: e.tags, content: e.content, sig: e.sig };
    try { return N.verifyEvent(Object.assign({}, out)) ? out : null; } catch(x){ return null; }
  }
  var KINDS = { 0: 'wants to change your profile', 1: 'wants to post a note', 3: 'wants to change who you follow', 4: 'wants to send a message', 5: 'wants to delete a post', 6: 'wants to repost', 7: 'wants to react to a post',
                13: 'wants to send a message', 16: 'wants to repost', 1111: 'wants to post a comment', 1984: 'wants to report something', 9734: 'wants to send a zap', 10002: 'wants to change your relays', 22242: 'wants to sign in to a relay',
                24242: 'wants to upload a file', 27235: 'wants to sign in to a service', 30023: 'wants to publish an article' };
  function words(t){ return KINDS[t.kind] || 'wants to sign something (kind ' + t.kind + ')'; }

  async function run(job){
    var m = job.m, p = job.p, t = null, s = await site(job.host), v = await chrome.storage.local.get('nostr');
    if(v.nostr === false) throw new Say('Nostr websites are turned off in the Favilla settings.', true);
    if(m === 'sign_event'){ t = template(p[0]); if(!t) throw new Say('That is not a Nostr event.', true); job.what = words(t); job.text = [0, 3, 22242, 27235, 4, 13].indexOf(t.kind) < 0 ? t.content.slice(0, 280) : ''; }
    else if(/^nip(04|44)_(en|de)crypt$/.test(m)){ if(typeof p[0] !== 'string' || !HEX.test(p[0]) || typeof p[1] !== 'string') throw new Say('That is not a message.', true); job.what = /decrypt/.test(m) ? 'wants to read your private messages' : 'wants to send a private message'; }
    else if(m !== 'get_public_key') throw new Say('That is not a Nostr request.', true);
    for(var go = 0; go < 2; go++){
      if(!s){
        if(!job.active) throw new Say('Open this page and sign in again.', true);
        if(held[job.host] && Date.now() < held[job.host]) throw new Say('Not now.', true);
        s = await connect(job);
      }
      if(m === 'get_public_key') return s.owner;
      if(!t && s.off && Date.now() - s.off < T.off) throw new Say(refusal('messages', job.host), true);   // a site asks for one message after another: the KEY is not asked each time
      var r = await rpc(job, s, m, t ? [JSON.stringify(t)] : [p[0], p[1]]);
      if(r.again){ s = null; continue; }
      if(!t) return typeof r.v === 'string' ? r.v : String(r.v);
      var e = signed(r.v, t, s.owner); if(!e) throw new Say('What came back from the KEY did not check out. Nothing was given to the site.');
      return e;
    }
    throw new Say('Your KEY does not know this site any more. Sign in again.');
  }

  // ---- one at a time, and what the pop-up shows --------------------------------------
  var queue = [], busy = null, held = {}, told = {};
  function show(job, o){
    job.shown = true;
    var now = { tab: job.tab, host: job.host, state: o.state, what: job.what || '', text: job.text || '', say: o.say || '', at: Date.now() };
    return chrome.storage.session.set({ nostrNow: now }).then(function(){ return chrome.action.openPopup(job.win === undefined ? undefined : { windowId: job.win }); })
      .catch(function(){ chrome.action.setBadgeBackgroundColor({ color: '#C9A45C' }); chrome.action.setBadgeText({ text: '!', tabId: job.tab }); }).catch(function(){});   // an older browser: the badge says to look
  }
  // A site signs in to its relays by itself, dozens at once when it opens (the owner's bench, 31 Dec 2026: a line of
  // 1.3 s each, close to a minute long). What a person did goes ahead of those; a site has at most ten of them
  // waiting, the newest for each relay, and one that waited 30 s is refused, not signed for nobody. Messages to read
  // (a site may ask for hundreds) stand in the same second line, with their own count: a note is never refused for them.
  // Coracle keeps its own queue and sends the next request only when the last is answered (1 Jan 2027: 50 relay sign-ins
  // took 75 s, and a like stood behind them in the page, where nothing here can see it). So when they come one at a time
  // a site gets six in a minute and the rest are refused at once, which empties its queue. `lone` is when each was let in.
  var lone = {};
  function oneByOne(host){
    if((busy && busy.host === host) || queue.some(function(j){ return j.host === host; })) return true;   // they wait here: the limits below are enough
    var now = Date.now(), l = (lone[host] || []).filter(function(at){ return now - at < T.lone; }), yes = l.length < LONE_MAX;
    if(yes) l.push(now);
    lone[host] = l; return yes;
  }
  function relayOf(m, p){
    if(m !== 'sign_event' || !p[0] || p[0].kind !== 22242) return null;
    var t = Array.isArray(p[0].tags) ? p[0].tags.find(function(x){ return Array.isArray(x) && x[0] === 'relay'; }) : null;
    return t && typeof t[1] === 'string' ? t[1] : '';
  }
  function late(j){ j.done({ ok: false, e: 'Favilla KEY: too many relay sign-ins at once' }); }
  function next(){
    var now = Date.now();
    queue = queue.filter(function(j){ if(j.relay === null || now - j.at < T.auth) return true; late(j); return false; });
    var k = queue.findIndex(function(j){ return j.cls === 'act'; });
    return queue.splice(k < 0 ? 0 : k, 1)[0];
  }
  function clear(job){ chrome.storage.session.remove('nostrNow').catch(function(){}); chrome.action.setBadgeText({ text: '', tabId: job.tab }).catch(function(){}); }
  async function pump(){
    if(busy) return;
    while((busy = next())){
      var job = busy;
      try { job.done({ ok: true, v: await run(job) }); if(job.shown) clear(job); }
      catch(e){
        var say = e instanceof Say ? e : new Say('Your KEY did not answer. Unplug it, plug it in again, and try once more.');
        job.done({ ok: false, e: 'Favilla KEY: ' + say.text });
        if(say.quiet){ if(job.shown) clear(job); if(job.asked) held[job.host] = Date.now() + 20000; }   // "not now" is not asked again at once
        else if(job.active && (!told[job.host] || Date.now() - told[job.host] > 20000)){ told[job.host] = Date.now(); await show(job, { state: 'say', say: say.text }); }
        else if(job.shown) clear(job);
      }
    }
  }
  chrome.runtime.onMessage.addListener(function(msg, sender, reply){
    if(!msg) return;
    if(msg.type === 'favilla-nostr' && sender.tab && sender.frameId === 0){
      var host = hostOf(sender.tab.url || sender.url || '');
      if(!host || typeof msg.m !== 'string' || !Array.isArray(msg.p)){ reply({ ok: false, e: 'Favilla KEY: not on this page' }); return; }
      var relay = relayOf(msg.m, msg.p), cls = relay !== null ? 'auth' : /decrypt$/.test(msg.m) ? 'msg' : 'act', mine = queue.filter(function(j){ return j.host === host && j.cls === cls; });
      if(relay !== null){
        if(!oneByOne(host)){ reply({ ok: false, e: 'Favilla KEY: too many relay sign-ins at once' }); return; }
        var old = relay && mine.find(function(j){ return j.relay === relay; });
        if(old){ queue.splice(queue.indexOf(old), 1); late(old); }
        else if(mine.length >= AUTH_MAX){ reply({ ok: false, e: 'Favilla KEY: too many relay sign-ins at once' }); return; }
      }
      if(queue.length >= 200 || (cls === 'act' && mine.length >= ACT_MAX) || (cls === 'msg' && mine.length >= MSG_MAX)){ reply({ ok: false, e: 'Favilla KEY: too many requests at once' }); return; }
      queue.push({ m: msg.m, p: msg.p, host: host, tab: sender.tab.id, win: sender.tab.windowId, active: !!sender.tab.active, relay: relay, cls: cls, at: Date.now(), done: reply }); pump();
      return true;
    }
    if(sender.tab && !(sender.url || '').startsWith(chrome.runtime.getURL(''))) return;   // the rest is for the extension's own pages
    if(msg.type === 'favilla-nostr-stop'){ if(busy) busy.stop = true; queue.splice(0).forEach(function(j){ j.done({ ok: false, e: 'Favilla KEY: stopped' }); }); reply({}); return; }
    if(msg.type === 'favilla-nostr-forget'){
      site(msg.host).then(function(s){
        if(!s) return;
        return setSite(msg.host, null).then(function(){ return D.find(); }).then(function(d){ return d ? D.request(C.BUNKER_REVOKE, F.unhex(N.getPublicKey(F.unhex(s.sk)))) : null; })
          .then(function(r){ return { key: !!r && r.type === C.R_ACK && (r.status === 0 || r.status === 3) }; }, function(){ return { key: false }; });
      }).then(function(r){ reply(r || {}); });
      return true;
    }
  });

  // ---- window.nostr is put into pages only while it can work --------------------------
  var IDS = ['favilla-nostr-page', 'favilla-nostr-link'], M = ['https://*/*', 'http://localhost/*', 'http://127.0.0.1/*'], syncing = Promise.resolve();
  function sync(){
    syncing = syncing.then(async function(){
      if(!chrome.scripting || !chrome.scripting.registerContentScripts || !D.hasHid()) return;
      var v = await chrome.storage.local.get(['nostr', 'pair']), want = v.nostr !== false && !!v.pair, have = (await chrome.scripting.getRegisteredContentScripts({ ids: IDS })).length === 2;
      if(want === have) return;
      try { await chrome.scripting.unregisterContentScripts({ ids: IDS }); } catch(e){}
      if(want) await chrome.scripting.registerContentScripts([
        { id: IDS[1], matches: M, js: ['nip07cs.js'], runAt: 'document_start', allFrames: false, persistAcrossSessions: true },
        { id: IDS[0], matches: M, js: ['nip07.js'], runAt: 'document_start', allFrames: false, world: 'MAIN', persistAcrossSessions: true }]);
    }).catch(function(){});
    return syncing;
  }
  chrome.storage.onChanged.addListener(function(c, area){
    if(area !== 'local') return;
    if(c.pair && !!c.pair.newValue !== !!c.pair.oldValue){ if(!c.pair.newValue) chrome.storage.local.remove('nsites'); sync(); }
    if(c.nostr) sync();
  });
  sync();
  root.FavillaNip07 = { hostOf: hostOf, label: label, template: template, signed: signed, sync: sync, T: T, collect: collect };
})(typeof globalThis !== 'undefined' ? globalThis : this);
