// phone.js - the pop-up's side of the browser link (firmware issue #136, docs/BROWSER_LINK.md).
// A computer the KEY is not plugged into: this shows a QR, the Favilla app on the phone scans
// it and asks the KEY, and the password comes back encrypted over Nostr relays and goes
// straight into the page's boxes.
//
// The password is held only in the call that fills the page. It is never stored, logged or put
// on the clipboard, and the session's key lives only in this window: closing it ends the session.
// The bytes are in link.js; this file is the screen, the relays and the page.
(function(){
  'use strict';
  var L = window.FavillaLink, N = window.FavillaNostr;
  var RELAYS = ['nos.lol', 'relay.damus.io', 'relay.primal.net'];
  var $ = function(id){ return document.getElementById(id); };
  var OP = L.OPS;
  var NAME = {}; NAME[OP.NEW] = 'Make a new password'; NAME[OP.CHANGE] = 'Change password'; NAME[OP.FILL] = 'Sign in';
  var WHY = {
    'declined': 'Cancelled on the phone or the KEY. Nothing was filled.',
    'locked': 'The KEY is locked. Enter the VAULT PIN on it, then try again.',
    'busy': 'The KEY is busy. Finish what is on its screen, then try again.',
    'timeout': 'Nobody pressed ENTER on the KEY in time. Try again.',
    'no-login': 'The KEY has no saved login for this site.',
    'not-vault': 'The KEY is not in VAULT mode. Restart it, choose VAULT, then try again.',
    'error': 'That did not work. Your phone says why.'
  };
  var tab = null, host = '', op = OP.FILL, run = null, next = false, first = false, far = false;   // far: the session is the service worker's (page by page)

  function now(){ return Math.floor(Date.now() / 1000); }
  function hostFor(url){   // https only, or this computer itself (test pages)
    try { var u = new URL(url); var h = u.hostname.replace(/^www\./i, '');
      if(u.protocol === 'https:') return { host: h };
      if(u.protocol === 'http:') return /^(localhost|127\.0\.0\.1)$/.test(h) ? { host: h } : { plain: true };
    } catch(e){}
    return {};
  }
  function browserName(){
    var ua = navigator.userAgent, b = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox' : 'Chrome';
    try { (navigator.userAgentData.brands || []).forEach(function(x){ if(/Brave/.test(x.brand)) b = 'Brave'; }); } catch(e){}
    var o = /Windows/.test(ua) ? 'Windows' : /CrOS/.test(ua) ? 'ChromeOS' : /Mac OS X/.test(ua) ? 'Mac' : /Linux/.test(ua) ? 'Linux' : '';
    return b + (o ? ' on ' + o : '');
  }

  // ---- this browser's long-term key and the relays ----
  function browserKey(){
    var make = function(){
      return chrome.storage.local.get('linkKey').then(function(v){
        if(typeof v.linkKey === 'string' && /^[0-9a-f]{64}$/.test(v.linkKey)) return N.hexToBytes(v.linkKey);
        var k = N.generateSecretKey();
        return chrome.storage.local.set({ linkKey: N.bytesToHex(k) }).then(function(){ return k; });
      });
    };
    return navigator.locks && navigator.locks.request ? navigator.locks.request('favilla-link-key', make) : make();
  }
  function relayList(){
    return chrome.storage.local.get('linkRelays').then(function(v){
      var r = Array.isArray(v.linkRelays) ? v.linkRelays.filter(function(x){ return typeof x === 'string' && L.RELAY.test(x); }).slice(0, 4) : [];
      return r.length ? r : RELAYS;
    });
  }

  // ---- the page ----
  function inPage(func, args){ return L.inPage(tab.id, func, args); }
  // The page script of these very files goes in first, every time: it leaves at once if it is
  // already there, and takes over from an older copy (a tab from before an update, or new files
  // on disk without a reload of the extension: bench, 22 Dec 2026).
  function look(){
    return chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['content.js'] }).then(function(){ return inPage(L.pageInfo); });
  }

  // ---- the screen ----
  function setOp(o){
    op = o; $('pname').textContent = o === OP.FILL ? 'Sign in with my phone' : NAME[o];
    [OP.NEW, OP.CHANGE, OP.FILL].forEach(function(x){ $('pop' + x).hidden = x === o; });
    $('uneed').textContent = o === OP.NEW ? 'needed' : 'optional';
    ublock();
    note('');
  }
  // The username box is for a new login, whose name the KEY cannot know. For a saved one the KEY
  // sends the username itself (owner, 22 Dec 2026). The KEY's camera and the USB buttons use it too.
  function ublock(){ $('ublock').hidden = !(op === OP.NEW || $('keyqr').open || $('phone').classList.contains('second')); }
  function note(t, bad){ $('pnote').textContent = t || (first ? 'One scan, then ENTER on the KEY for each page. New here? Type your email on the page first.' : 'Your phone asks the KEY. The password goes straight into the page.'); $('pnote').classList.toggle('bad', !!bad); }
  function off(t){ $('pgo').disabled = true; $('pops').hidden = true; note(t); }
  function show(part){   // which part of the running session is on screen
    $('home').hidden = part !== 'home'; $('run').hidden = part === 'home';
    ['rwait', 'rqr', 'rcode', 'rend'].forEach(function(x){ $(x).hidden = x !== part; });
    if(part !== 'home') window.scrollTo(0, 0);
    if(part !== 'rend') $('rcancel').className = 'btn ghost';
  }
  function end(good, title, text, again){
    $('rend').className = good ? 'good' : 'bad';
    $('rtitle').textContent = title; $('rtext').textContent = text;
    $('ragain').hidden = !again; show('rend');
    $('rcancel').textContent = good ? 'Done' : 'Back'; $('rcancel').className = good ? 'btn' : 'btn ghost';
  }
  function draw(text){
    var qr = window.qrcode(0, 'L'); qr.addData(text, 'Byte'); qr.make();
    var cv = $('pqr'), n = qr.getModuleCount(), q = 4, all = n + 2 * q, css = Math.max(2, Math.floor(292 / all)), px = css * 2;
    cv.width = cv.height = all * px; cv.style.width = cv.style.height = all * css + 'px';
    var c = cv.getContext('2d'); c.fillStyle = '#fff'; c.fillRect(0, 0, cv.width, cv.height); c.fillStyle = '#000';
    for(var r = 0; r < n; r++) for(var k = 0; k < n; k++) if(qr.isDark(r, k)) c.fillRect((k + q) * px, (r + q) * px, px, px);
  }

  function stop(){
    if(!run) return;
    var r = run; run = null; r.over = true;
    clearInterval(r.tick); clearTimeout(r.wait); clearTimeout(r.more);
    r.relays.forEach(function(x){ x.close(); });
    r.esk.fill(0);
    var cv = $('pqr'); cv.width = cv.height = 1;
  }

  function start(){
    var user = $('user').value.trim();
    if(user.length > 100 || /[^\x20-\x7E]/.test(user)){ note('That username has characters the KEY cannot keep.', true); return; }
    if(op === OP.NEW && !user){ note('Type the username or email you are signing up with first.', true); $('user').focus(); return; }
    stop();
    if(next && op === OP.FILL){ startPages(); return; }
    $('rcancel').textContent = 'Cancel'; $('rwhat').textContent = NAME[op]; $('rsite').textContent = host;
    show('rwait');
    var r = run = { over: false, esk: N.generateSecretKey(), relays: [], session: null, op: op, tick: 0, wait: 0, more: 0 };
    Promise.all([browserKey(), relayList()]).then(function(v){
      if(r.over) return;
      var bsk = v[0], filter = { kinds: [L.KIND], '#p': [N.getPublicKey(r.esk)], since: now() - 60 };
      var ready = function(){ return r.relays.filter(function(x){ return x.ready; }); };
      var go = function(){
        if(r.over || r.session) return;
        clearTimeout(r.wait);
        var qr = L.makeQr({ op: r.op, bsk: bsk, esk: r.esk, now: now(), relays: ready().map(function(x){ return x.name; }), name: browserName(), site: host, user: user });
        bsk.fill(0);
        r.session = L.session(r.esk, qr.fields); r.t = qr.fields.t;
        draw(next ? L.camera(qr.uri) : qr.uri); how(); $('rkeep2').hidden = false; show('rqr'); r.tick = setInterval(tick, 500); tick();
      };
      v[1].forEach(function(name){
        r.relays.push(L.Relay(name, filter, function(){
          if(r.over || r.session) return;
          if(ready().length === v[1].length) go();
          else if(!r.more) r.more = setTimeout(go, 800);   // a moment for the others, then show it
        }, function(ev){ if(!r.over && r.session) act(r, r.session.feed(ev, now())); }));
      });
      r.wait = setTimeout(function(){
        if(r.over || r.session) return;
        stop(); end(false, 'No connection', 'None of the relays that carry the answer could be reached. Check this computer\u2019s internet, or change the relays in Settings.', true);
      }, 10000);
    }).catch(function(){ if(!r.over){ stop(); end(false, 'That did not work', 'The code could not be made. Try again.', true); } });

    function tick(){
      if(r.over) return;
      var t = now();
      if(r.session.expired(t)){ stop(); end(false, 'Time ran out', r.session.phone() ? 'No answer came back. Look at your phone: if the KEY saved a password, use Sign in here to fill it.' : 'Nobody scanned the code in time.', true); return; }
      if(r.session.phone()) return;
      var left = r.t + L.QR_TTL - t;
      if(left > 0) $('rleft').textContent = 'Keep this window open. Runs out in ' + Math.floor(left / 60) + ':' + String(left % 60).padStart(2, '0');
      else if(left > -10) $('rleft').textContent = 'Checking for a late scan\u2026';   // scanned in the last second: its hello may still be on the way
      else { stop(); end(false, 'The code ran out', 'A code works once, for 2 minutes. Make a new one and scan it.', true); }
    }
  }

  function how(){ $('how1').hidden = next; $('how2').hidden = !next; }

  // ---- page by page (op 4): the session runs in the service worker, this only shows it ----
  function startPages(){
    far = true; $('rcancel').textContent = 'Stop'; $('rwhat').textContent = NAME[OP.FILL]; $('rsite').textContent = host; show('rwait');
    Promise.all([browserKey(), relayList()]).then(function(v){
      var key = N.bytesToHex(v[0]); v[0].fill(0);
      return chrome.runtime.sendMessage({ type: 'ls-start', o: { tab: tab.id, host: host, key: key, relays: v[1], name: browserName() } });
    }).catch(function(){ far = false; end(false, 'That did not work', 'The code could not be made. Try again.', true); });
  }
  var drawn = '', left = 0;
  function pagesState(s){
    if(!far) return;
    clearInterval(left);
    if(!s.on){ far = false; drawn = ''; if(s.last) end(!s.bad, s.bad ? 'Stopped' : 'Done', s.last, s.bad); else show('home'); return; }
    if(s.tab !== tab.id) return;
    $('rcancel').textContent = 'Stop'; $('rwhat').textContent = NAME[OP.FILL]; $('rsite').textContent = s.host;
    if(s.phase === 'wait'){ show('rwait'); return; }
    if(s.phase === 'qr'){
      if(drawn !== s.uri){ draw(s.uri); drawn = s.uri; }
      how(); show('rqr');
      var t = function(){ var n = s.t + L.QR_TTL - now(); $('rleft').textContent = n > 0 ? 'Runs out in ' + Math.floor(n / 60) + ':' + String(n % 60).padStart(2, '0') : 'Checking for a late scan\u2026'; };
      t(); left = setInterval(t, 500); return;
    }
    $('rnum').textContent = s.code.slice(0, 3) + ' ' + s.code.slice(3); $('rkeep2').hidden = true;
    $('rphone').textContent = s.msg || 'If they match, follow your phone.'; $('rphone').classList.toggle('bad', s.bad);
    show('rcode');
  }
  chrome.runtime.onMessage.addListener(function(m, from){ if(m && m.type === 'ls-state' && from.id === chrome.runtime.id && !from.tab) pagesState(m.state); });

  function act(r, a){
    if(!a) return;
    if(a.show === 'code'){
      $('rnum').textContent = a.code.slice(0, 3) + ' ' + a.code.slice(3);
      $('rphone').textContent = r.op === OP.CHANGE ? 'If they match, follow your phone. The KEY asks twice: press ENTER to send the current password, then hold ENTER to save the new one.'
        : r.op === OP.NEW ? 'If they match, follow your phone, then hold ENTER on the KEY to save it.' : 'If they match, follow your phone, then press ENTER on the KEY.';
      $('rcancel').textContent = 'Stop'; show('rcode'); return;
    }
    if(a.failed){ stop(); end(false, 'Not filled', WHY[a.failed] || WHY.error, true); return; }
    if(a.fill){
      var d = { host: host, op: r.op, user: a.fill.user, password: a.fill.password };
      if(a.fill.current !== undefined) d.current = a.fill.current;
      a.fill = null;
      inPage(L.pageFill, [d]).catch(function(){ return { filled: 0 }; }).then(function(res){
        d.password = d.current = ''; d = null;
        res = res || { filled: 0 };
        var n = res.filled | 0, pw = res.passwords | 0;
        if(!r.over){
          var ev = r.session.done(n, now());
          if(ev) r.relays.forEach(function(x){ x.send(ev); });
        }
        clearInterval(r.tick);
        setTimeout(function(){ if(run === r) stop(); }, 3000);   // let the phone's "Filled" go out
        var saved = r.op === OP.FILL ? 'The login was not filled. ' : 'The KEY saved the new password, but it was not filled. ';
        if(res.moved) end(false, 'The page changed', saved + 'This tab is now on another site. Go back to ' + host + ' and use Sign in here.', false);
        else if(!pw) end(false, 'No box to fill', saved + 'Open the page\u2019s password box, then use Sign in here.', false);
        else if(res.max) end(false, 'Too long for this site', 'This site\u2019s box takes ' + res.max + ' characters, and the password is longer. Do not send the form yet: change the password to a shorter one first.', false);
        else end(true, 'Filled', r.op === OP.NEW ? 'The password is in the page and saved on your KEY. Finish signing up on the page.'
          : r.op === OP.CHANGE ? 'The new password is in the page and saved on your KEY. Press the page\u2019s own button to change it.' : 'Press the page\u2019s own sign-in button.', false);
      });
    }
  }

  // ---- start-up ----
  $('pgo').addEventListener('click', start);
  $('ragain').addEventListener('click', start);
  $('rcancel').addEventListener('click', function(){ if($('rcancel').textContent === 'Done' && !far){ window.close(); return; } if(far){ far = false; drawn = ''; clearInterval(left); chrome.runtime.sendMessage({ type: 'ls-stop' }).catch(function(){}); } stop(); show('home'); });
  [OP.NEW, OP.CHANGE, OP.FILL].forEach(function(x){ $('pop' + x).addEventListener('click', function(){ setOp(x); }); });
  $('user').addEventListener('input', function(){ if(!$('pgo').disabled) note(''); });
  $('keyqr').addEventListener('toggle', ublock);
  new MutationObserver(ublock).observe($('phone'), { attributes: true, attributeFilter: ['class'] });
  window.addEventListener('pagehide', stop);

  // 0.6.2: opened by the button in the page's login box: straight to the QR, once the page has been
  // looked at and popup.js has read the username.
  var looked = false, asked = false;
  function auto(){
    if(asked || !looked || !window.__favillaFilled) return;
    asked = true;
    chrome.storage.session.get('phoneAsk').then(function(v){
      var a = v.phoneAsk; if(!a) return;
      chrome.storage.session.remove('phoneAsk');
      if(a.tab === tab.id && Date.now() - a.at < 10000 && !$('pgo').disabled && !run) start();
    }).catch(function(){});
  }
  var pageUser = '';
  window.__favillaReady = function(){ if(pageUser && !$('user').value) window.__favillaSetUser(pageUser); auto(); };   // popup.js has filled its boxes
  setOp(OP.FILL); $('pgo').disabled = true;
  L.next().then(function(v){ next = v; return chrome.tabs.query({ active: true, currentWindow: true }); }).then(function(tabs){
    tab = tabs && tabs[0]; var h = tab ? hostFor(tab.url || '') : {};
    if(h.plain){ off('This page is not secure (http), so Favilla will not put a password in it.'); return; }
    if(!h.host){ off('Open the site\u2019s sign-in or sign-up page, then click Favilla again.'); return; }
    host = h.host; $('phost').textContent = host; $('fav').textContent = host.charAt(0);
    if(host.length > 100){ off('This site\u2019s address is too long for the KEY.'); return; }
    return look().then(function(i){
      if(!i){ off('Refresh this page, then click Favilla again.'); return; }
      first = !i.boxes && (!!i.first || !!i.code);
      if(!i.boxes && !(next && first)){ off(i.first ? 'This site asks for your email or username first. Fill it in, press the site\u2019s own button, and click Favilla again when the password box appears.' : 'No password box found on this page. Open the sign-in or sign-up form, then click Favilla again.'); return; }
      setOp(i.boxes ? i.kind : OP.FILL); pageUser = i.user || '';
      $('pgo').disabled = false; if(first) $('pops').hidden = true;
      return chrome.runtime.sendMessage({ type: 'ls-get' }).catch(function(){ return null; }).then(function(s){
        if(s && s.on && s.tab === tab.id){ asked = far = true; chrome.storage.session.remove('phoneAsk').catch(function(){}); pagesState(s); }   // a scan is already open for this tab
        looked = true; window.__favillaReady();
      });
    });
  }).catch(function(){ off('This page cannot be read, so Favilla cannot fill it.'); });
})();
