// linksession.js - the browser link page by page (op 4; docs/BROWSER_LINK.md, firmware issue #145).
// Runs in the service worker, because the pop-up closes when the owner presses the site's own
// Continue button and the next page is where the password goes. One scan, then one ENTER on the
// KEY for each page, as over USB. What is kept between pages is this session's key, in memory,
// for 5 minutes at most. A password is only ever in the call that puts it in the page.
(function(root){
  'use strict';
  var L = root.FavillaLink, N = root.FavillaNostr, cur = null;
  var AFTER = 90000, WAIT = 150000;   // the time a code page may still follow; the longest an ask may take
  var ASK = { user: 'Press ENTER on the KEY to fill your username.', login: 'Press ENTER on the KEY to fill the password.', code: 'Press ENTER on the KEY to fill the code.',
              'new': 'Hold ENTER on the KEY to save the new password.', change: 'The KEY asks twice: ENTER for the current password, then hold ENTER for the new one.' };
  var FILLED = { user: 'Username filled. Press the site\u2019s own button to go on.', login: 'Password filled. Press the site\u2019s own button to sign in.', code: 'Code filled.',
                 'new': 'Password filled and saved on your KEY. Finish signing up on the page.', change: 'New password filled and saved on your KEY. Press the page\u2019s own button.' };
  var WHY = { declined: 'Cancelled. Press the Favilla button in the box to ask again.', locked: 'The KEY is locked. Enter the VAULT PIN, then press the Favilla button in the box.', busy: 'The KEY is busy. Finish what is on its screen, then press the Favilla button in the box.',
              timeout: 'Nobody pressed ENTER in time. Press the Favilla button in the box to ask again.', 'not-vault': 'The KEY is not in VAULT mode. Restart it, choose VAULT, then press the Favilla button in the box.', error: 'That did not work. Your phone says why.' };
  var NONE = { user: 'The KEY has no login for this site. New here? Type your email and press the site\u2019s own button.', login: 'The KEY has no login for this site.', code: 'The KEY has no code for this site.', change: 'The KEY has no login for this site to change.' };
  function now(){ return Math.floor(Date.now() / 1000); }
  function hostOf(u){ try { u = new URL(u); var h = u.hostname.replace(/^www\./i, ''); return u.protocol === 'https:' || (u.protocol === 'http:' && /^(localhost|127\.0\.0\.1)$/.test(h)) ? h : ''; } catch(e){ return ''; } }

  function view(){ var c = cur; return c ? { on: true, tab: c.tab, host: c.host, phase: c.phase, uri: c.phase === 'qr' ? c.uri : '', t: c.t, code: c.code, msg: c.msg, bad: c.bad } : { on: false }; }
  function tell(){ chrome.runtime.sendMessage({ type: 'ls-state', state: view() }).catch(function(){}); }
  function badge(c, t){ try { chrome.action.setBadgeBackgroundColor({ color: '#C9A45C' }); chrome.action.setBadgeText({ tabId: c.tab, text: t }).catch(function(){}); } catch(e){} }
  function say(c, msg, bad){ c.msg = msg; c.bad = !!bad; tell(); chrome.tabs.sendMessage(c.tab, { type: 'favilla-say', text: msg }).catch(function(){}); }

  function stop(why){   // why: a last line for the pop-up; none when the owner stopped it
    var c = cur; if(!c) return; cur = null;
    clearInterval(c.live); clearTimeout(c.after); clearInterval(c.gone); clearTimeout(c.wait); clearTimeout(c.more);
    var ev = c.s && !c.s.over() ? c.s.end(now()) : null;
    if(ev) c.relays.forEach(function(x){ x.send(ev); });
    setTimeout(function(){ c.relays.forEach(function(x){ x.close(); }); c.esk.fill(0); }, 1500);   // let "end" go out
    badge(c, '');
    chrome.runtime.sendMessage({ type: 'ls-state', state: { on: false, last: why || '', bad: !!c.bad } }).catch(function(){});
  }

  // from the pop-up: a session for this tab
  function start(o){
    if(cur) stop();
    var c = cur = { tab: o.tab, host: o.host, user: '', phase: 'wait', esk: N.generateSecretKey(), relays: [], asked: {}, msg: '', bad: false, code: '', uri: '', t: 0 };
    var bsk = N.hexToBytes(o.key), filter = { kinds: [L.KIND], '#p': [N.getPublicKey(c.esk)], since: now() - 60 };
    function ready(){ return c.relays.filter(function(x){ return x.ready; }); }
    function go(){
      if(cur !== c || c.s) return;
      clearTimeout(c.wait);
      var qr = L.makeQr({ op: L.OPS.PAGES, bsk: bsk, esk: c.esk, now: now(), relays: ready().map(function(x){ return x.name; }), name: o.name, site: c.host, user: '' });
      bsk.fill(0); c.s = L.pages(c.esk, qr.fields); c.t = qr.fields.t; c.uri = L.camera(qr.uri); c.phase = 'qr'; tell();
    }
    o.relays.forEach(function(name){
      c.relays.push(L.Relay(name, filter, function(){
        if(cur !== c || c.s) return;
        if(ready().length === o.relays.length) go(); else if(!c.more) c.more = setTimeout(go, 800);
      }, function(ev){ if(cur === c && c.s) heard(c, c.s.feed(ev, now())); }));
    });
    c.wait = setTimeout(function(){ if(cur === c && !c.s){ c.bad = true; stop('None of the relays that carry the answer could be reached. Check this computer\u2019s internet, or change the relays in Settings.'); } }, 10000);
    // the worker must stay up while a session is open: any extension call counts as activity
    c.live = setInterval(function(){
      if(cur !== c) return;
      chrome.runtime.getPlatformInfo(function(){});
      if(!c.s) return;
      if(!c.s.phone() && now() > c.t + L.QR_TTL + 10){ c.bad = true; stop('The code ran out. A code works once, for 2 minutes.'); }
      else if(c.s.expired(now())){ c.bad = true; stop('Time ran out: a scan lasts 5 minutes. Scan again to go on.'); }
    }, 5000);
    tell();
  }

  function heard(c, a){
    if(!a) return;
    if(a.show === 'code'){ c.code = a.code; c.phase = 'code'; badge(c, '\u2022'); tell(); page(c, false); return; }
    if(a.ended){ stop('Stopped on the phone.'); return; }
    clearTimeout(c.wait);
    if(a.failed){ c.phase = 'run'; say(c, (a.failed === 'no-login' && NONE[a.w]) || WHY[a.failed] || WHY.error, true); page(c, false); return; }
    fill(c, a.fill);
  }
  function fill(c, g){
    var d = { host: c.host, w: g.w, op: g.w === 'new' ? 1 : g.w === 'change' ? 2 : 3, user: g.user || c.user || '', password: g.password || '', code: g.code || '' }, i = g.i, w = g.w;
    if(g.current !== undefined) d.current = g.current;
    if(g.user) c.user = g.user;   // the username only, so the next page can be asked for the same login
    g.password = g.current = g.code = ''; g = null;
    L.inPage(c.tab, L.pageFill, [d]).catch(function(){ return null; }).then(function(res){
      d.password = d.current = d.code = ''; d = null;
      if(cur !== c) return;
      res = res || { filled: 0 };
      var n = res.filled | 0, ev = c.s.done(i, n, now()); if(ev) c.relays.forEach(function(x){ x.send(ev); });
      c.phase = 'run';
      if(!n || (w !== 'user' && w !== 'code' && !res.passwords)){ say(c, (w === 'new' || w === 'change' ? 'The KEY saved the new password, but' : 'The KEY answered, but') + ' the page had changed, so it was not filled. Press the Favilla button in the box to ask again.', true); page(c, false); return; }   // the owner may have gone on by hand
      if(res.max){ say(c, 'This site\u2019s box takes ' + res.max + ' characters and the password is longer. Do not send the form.', true); return; }
      say(c, FILLED[w]);
      if(w === 'user') return;
      if(w === 'login'){ clearTimeout(c.after); c.after = setTimeout(function(){ if(cur === c) stop(FILLED[w]); }, AFTER); c.signed = true; watch(c); }   // a code page may follow
      else stop(FILLED[w]);
    });
  }

  // The password is in the page. Once the sign-in page has gone for good, tell the phone it is over
  // (owner's bench, 22 Dec 2026: signed in, and the phone went on waiting for a next page).
  function watch(c){
    var clear = 0; clearInterval(c.gone);
    c.gone = setInterval(function(){
      if(cur !== c){ clearInterval(c.gone); return; }
      if(c.s.waiting()){ clear = 0; return; }
      L.inPage(c.tab, L.pageBusy).catch(function(){ return true; }).then(function(busy){
        if(cur !== c || c.s.waiting()) return;
        clear = busy === false ? clear + 1 : 0;
        if(clear >= 3) stop('Finished. The sign-in page has gone.');
      });
    }, 1500);
  }

  // What does the page in front of the owner have? Ask for it: by itself once for each kind of
  // page, again only when the owner presses the button in the box.
  function page(c, pressed){
    return chrome.tabs.get(c.tab).then(function(t){
      if(cur !== c || !c.s || !c.s.phone()) return;
      if(hostOf(t.url || '') !== c.host) return;   // another site in the tab: nothing is asked for it
      return chrome.scripting.executeScript({ target: { tabId: c.tab }, files: ['content.js'] }).then(function(){ return L.inPage(c.tab, L.pageInfo); }).then(function(i){
        if(cur !== c || !i) return;
        var w = i.boxes ? (i.kind === 1 ? 'new' : i.kind === 2 ? 'change' : 'login') : i.first ? 'user' : i.code ? 'code' : '';
        if(!w || c.s.waiting()){ if(pressed && w) say(c, ASK[c.s.waiting()]); return; }
        if(i.typed) c.user = i.typed;
        if(w === 'user' && i.typed && !pressed){ c.phase = 'code'; say(c, 'Press the site\u2019s own button to go on. Favilla fills the next page.'); return; }   // the owner has typed it
        if(w === 'user' && c.signed && !pressed) return;   // signed in: an email box now is a newsletter's, not a sign-in
        if(c.asked[w] && !pressed) return;
        var ev = c.s.ask(w, w === 'user' ? '' : c.user, now());
        if(!ev){ if(w === 'new' && !c.user) say(c, 'The KEY needs a username for a new login. Press Stop in the Favilla pop-up, choose Make a password, and type it there.', true); return; }
        c.asked[w] = true; clearTimeout(c.after);
        c.relays.forEach(function(x){ x.send(ev); });
        clearTimeout(c.wait); c.wait = setTimeout(function(){ if(cur === c && c.s.waiting()){ c.s.drop(); say(c, WHY.timeout, true); } }, WAIT);
        say(c, ASK[w]);
      });
    }).catch(function(){});
  }

  chrome.runtime.onMessage.addListener(function(m, sender, reply){
    if(!m || sender.id !== chrome.runtime.id) return;
    if(sender.tab && sender.url && sender.url.indexOf(chrome.runtime.getURL('')) !== 0){   // the script beside a web page
      if(m.type === 'favilla-page' && cur && sender.tab.id === cur.tab && sender.frameId === 0 && hostOf(sender.tab.url || '') === cur.host){
        if(typeof m.user === 'string' && m.user && m.user.length <= 100 && !/[^\x20-\x7E]/.test(m.user)) cur.user = m.user;   // typed on the username page: a new login on the next page needs it
        page(cur, false);
      }
      return;
    }
    if(m.type === 'ls-get'){ reply(view()); return; }
    if(m.type === 'ls-stop'){ stop(); reply({}); return; }
    if(m.type === 'ls-start'){ start(m.o); reply({}); return; }
  });
  chrome.tabs.onRemoved.addListener(function(id){ if(cur && cur.tab === id) stop(); });
  // the button in the box, while a session is open for that tab
  root.FavillaSession = { press: function(tab){ if(!cur || cur.tab !== tab || !cur.s || !cur.s.phone()) return false; page(cur, true); return true; } };
})(self);
