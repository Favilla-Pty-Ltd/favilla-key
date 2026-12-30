// Settings: connect the KEY over WebHID, pair this browser (6-digit
// comparison), test it, unpair. Vault phase 5 stage 2 (4 Nov 2026).
(function(){
  'use strict';
  var F = window.FavillaChan, D = window.FavillaDev;
  var $ = function(id){ return document.getElementById(id); };
  var log = $('log'), msgT = 0;
  // the page's one line, and the list under Advanced
  function say(t, bad){ log.textContent += t + '\n'; $('msg').textContent = t; $('msg').className = bad ? 'msg bad' : 'msg'; clearTimeout(msgT); if(!bad) msgT = setTimeout(function(){ $('msg').textContent = ''; }, 12000); }
  var WHY = { 4: 'Your KEY is not in VAULT mode. Restart it and choose VAULT.', 5: 'Enter the VAULT PIN on your KEY first.', 6: 'Your KEY is busy. Finish what is on its screen.',
              8: 'This browser is not paired with that KEY.', 9: 'Out of step with your KEY. Unpair and pair again.', 10: 'Your KEY is not ready to pair. On the KEY: Settings, Browsers, Pair a browser. Then click Connect my KEY again.',
              11: 'Refused on the KEY. Nothing was saved.', 12: 'Your KEY already has 4 browsers. Remove one in Settings, Browsers on the KEY.' };
  var LIFE = { 1: 'VAULT mode, PIN not entered yet', 2: 'VAULT mode, ready', 3: 'NOSTR mode over USB, for Nostr websites', 4: 'another mode' };

  function refresh(){
    return D.getPair().then(function(p){
      var d = D.device(), hid = D.hasHid();
      ['ping10', 'flash', 'con', 'klogClear'].forEach(function(x){ $(x).disabled = !d; });
      $('test').disabled = !d || !p;
      if(d) klogStart(); else klogStop();
      $('title').textContent = p || !hid ? 'Settings' : 'Pair this browser';
      $('pairpage').hidden = !!p || !hid; $('keypage').hidden = !p && hid; $('signpage').hidden = $('nostrpage').hidden = !p;
      if(!hid){ $('state').textContent = 'No USB in this browser'; $('statesub').textContent = 'Use Chrome or Edge to plug your KEY in. Signing in with your phone works here.'; $('connect').hidden = $('forget').hidden = true; return; }
      if(!p) return;
      $('state').textContent = d ? 'Paired and plugged in' : 'Paired, not plugged in';
      $('statesub').textContent = (d ? 'This browser can ask your KEY to sign in.' : 'Plug your KEY in. If it is, click Connect.') + ' On the KEY this is Browser ' + p.keyId.slice(0, 6).toUpperCase() + '.';
      $('connect').hidden = !!d; $('forget').hidden = false;
    });
  }
  D.find().then(refresh, refresh);
  // 0.5.13: the page used to reload itself here, which emptied the Bench log at
  // the very moment it mattered (a KEY reset). Now it drops the handle, stops
  // pulling, and polls for the KEY to come back, keeping everything on screen.
  navigator.hid && navigator.hid.addEventListener('connect', function(){ D.find().then(refresh, function(){}); });
  navigator.hid && navigator.hid.addEventListener('disconnect', function(e){
    D.drop(e.device); klogStop(); say('Your KEY was unplugged or restarted.');
    refresh();
    var tries = 0, t = setInterval(function(){
      D.find().then(function(d){ if(d){ clearInterval(t); say('Your KEY is back.'); refresh(); } else if(++tries > 240){ clearInterval(t); } }, function(){});
    }, 500);
  });

  function pick(){
    return D.choose().then(function(d){ if(!d) say('Nothing picked. Is your KEY plugged in?', true); return refresh().then(function(){ return d; }); });
  }
  $('connect').addEventListener('click', function(){ pick().catch(function(e){ say('Could not connect: ' + e.message, true); }); });

  // one button: pick the KEY if this browser does not know it yet, then pair
  $('pair').addEventListener('click', function(){
    var b = $('pair'); b.disabled = true; $('msg').textContent = '';
    (D.device() ? Promise.resolve(D.device()) : pick()).then(function(d){
      if(!d) return;
      return D.pair().then(function(r){
        if(r.error !== undefined){ say(WHY[r.error] || ('Your KEY said no (' + r.error + ').'), true); return; }
        $('code').textContent = r.code.slice(0, 3) + ' ' + r.code.slice(3);
        $('codeBox').hidden = false; $('codeBox').scrollIntoView({ block: 'center' });
        return r.done.then(function(st){
          if(st === 0) say('Paired. You can now sign in with one press on your KEY.');
          else say(WHY[st] || ('Not paired (' + st + ').'), true);
          return refresh();
        });
      });
    }).catch(function(e){ say('Pairing stopped: ' + e.message, true); }).then(function(){ $('codeBox').hidden = true; b.disabled = false; });
  });

  $('test').addEventListener('click', function(){
    D.request(F.C.HELLO, null).then(function(r){
      if(r.plain || r.type !== F.C.R_HELLO){ say(WHY[r.status] || ('Your KEY said no (' + r.status + ').'), true); return; }
      var drop = new TextDecoder().decode(r.body.subarray(2, 10)).replace(/\0.*$/, '');   // 11ah: HELLO now carries 8 more bytes (the pair id) after the drop name
      say('Paired and answering: ' + (LIFE[r.body[1]] || 'unknown mode') + ', firmware drop ' + drop + '.');
    }).catch(function(e){ say('Test failed: ' + e.message, true); });
  });

  // two clicks, the second within 5 s
  var sure = 0;
  $('forget').addEventListener('click', function(){
    var b = $('forget');
    if(!sure){ b.textContent = 'Click again to unpair'; sure = setTimeout(function(){ sure = 0; b.textContent = 'Unpair'; }, 5000); return; }
    clearTimeout(sure); sure = 0; b.textContent = 'Unpair';
    D.forget().then(function(){ return refresh(); }).then(function(){ say('Unpaired here. Remove it on the KEY too: Settings, Browsers.'); });
  });

  // automatic asks (on by default) and the sites they are off for
  function loadAuto(){
    return chrome.storage.local.get(['auto', 'noAuto']).then(function(v){
      $('auto').checked = v.auto !== false;
      var list = Array.isArray(v.noAuto) ? v.noAuto : [], ul = $('offlist'); ul.textContent = '';
      $('offwrap').hidden = !list.length; $('offcount').textContent = list.length + (list.length === 1 ? ' site' : ' sites');
      list.forEach(function(h){
        var li = document.createElement('li'), sp = document.createElement('span'), b = document.createElement('button');
        sp.textContent = h; b.textContent = 'Ask again'; b.className = 'act';
        b.addEventListener('click', function(){ chrome.storage.local.set({ noAuto: list.filter(function(x){ return x !== h; }) }).then(loadAuto); });
        li.appendChild(sp); li.appendChild(b); ul.appendChild(li);
      });
    });
  }
  $('auto').addEventListener('change', function(){ chrome.storage.local.set({ auto: $('auto').checked }); say($('auto').checked ? 'Your KEY is asked on login pages.' : 'Your KEY is asked only when you click Favilla.'); });
  loadAuto();
  // 0.9.0 (#185): Nostr websites (on by default), and the ones the KEY let in
  function loadNostr(){
    return chrome.storage.local.get(['nostr', 'nsites']).then(function(v){
      $('nostron').checked = v.nostr !== false;
      var s = v.nsites || {}, list = Object.keys(s).sort(), ul = $('nlist'); ul.textContent = '';
      $('nwrap').hidden = !list.length; $('ncount').textContent = list.length + (list.length === 1 ? ' site' : ' sites');
      list.forEach(function(h){
        var li = document.createElement('li'), sp = document.createElement('span'), b = document.createElement('button');
        sp.textContent = h; b.textContent = 'Disconnect'; b.className = 'act';
        b.addEventListener('click', function(){ b.disabled = true; chrome.runtime.sendMessage({ type: 'favilla-nostr-forget', host: h }).then(function(r){ say(r && r.key ? 'Disconnected, here and on your KEY.' : 'Disconnected here. Remove it on the KEY too: NOSTR, Websites.'); return loadNostr(); }); });
        li.appendChild(sp); li.appendChild(b); ul.appendChild(li);
      });
    });
  }
  $('nostron').addEventListener('change', function(){ chrome.storage.local.set({ nostr: $('nostron').checked }); say($('nostron').checked ? 'Nostr websites can ask your KEY. Refresh the ones that are open.' : 'Nostr websites cannot ask your KEY. Refresh the ones that are open.'); });
  loadNostr();
  $('ver').textContent = 'Version ' + chrome.runtime.getManifest().version;

  // 11u: the KEY's log and console over the channel (bench builds only; the
  // KEY ignores LOG and CON otherwise). LOG: [0x02][cursor u32 LE][want u8],
  // answered by up to `want` reports [0x82][flags][len][next u32 LE][57 bytes].
  var klog = $('klog'), kcur = 0, ktimer = null, kbusy = false, kquiet = 0, kseen = false;
  function klogAppend(t){
    var stick = klog.scrollTop + klog.clientHeight >= klog.scrollHeight - 4;
    klog.textContent += t;
    if(klog.textContent.length > 200000) klog.textContent = klog.textContent.slice(-150000);
    if(stick) klog.scrollTop = klog.scrollHeight;
  }
  function klogPull(){
    var d = D.device(); if(!d || kbusy) return; kbusy = true;
    var out = new Uint8Array(64); out[0] = 2; out[1] = kcur & 255; out[2] = (kcur >>> 8) & 255; out[3] = (kcur >>> 16) & 255; out[4] = (kcur >>> 24) & 255; out[5] = 32;
    var dec = new TextDecoder(), got = 0, done = false, t;
    function finish(){ if(done) return; done = true; clearTimeout(t); d.removeEventListener('inputreport', h); kbusy = false;
      kquiet = got ? 0 : Math.min(kquiet + 1, 8); }
    function h(e){
      var b = new Uint8Array(e.data.buffer); if(b[0] !== 0x82) return;
      got++; kseen = true;
      var next = (b[3] | (b[4] << 8) | (b[5] << 16) | (b[6] << 24)) >>> 0, n = b[2];
      if(b[1] & 2) klogAppend('[... earlier lines lost ...]\n');
      if(n) klogAppend(dec.decode(b.subarray(7, 7 + n)));
      kcur = next;
      if(!(b[1] & 1)) finish();
      else { clearTimeout(t); t = setTimeout(finish, 400); }
    }
    d.addEventListener('inputreport', h);
    t = setTimeout(finish, 600);
    d.sendReport(0, out).catch(function(){ finish(); });
  }
  // 0.5.13: a reconnect (the KEY restarted, or was replugged) keeps what was pulled before it, under a marker; only Clear log empties the panel
  function klogStart(){ if(ktimer) return; kcur = 0; if(klog.textContent) klogAppend('\n==== KEY reconnected ' + new Date().toLocaleTimeString() + ' ====\n'); ktimer = setInterval(function(){ klogPull(); }, 250); }
  function klogStop(){ if(ktimer){ clearInterval(ktimer); ktimer = null; } }
  $('klogClear').addEventListener('click', function(){ klog.textContent = ''; });
  // 0.5.17: the whole log to the clipboard in one press (works after the KEY has gone too)
  $('klogCopy').addEventListener('click', function(){
    var b = $('klogCopy'), t = klog.textContent;
    function done(m){ b.textContent = m; setTimeout(function(){ b.textContent = 'Copy log'; }, 1500); }
    if(!t){ done('Log is empty'); return; }
    navigator.clipboard.writeText(t).then(function(){ done('Copied ' + Math.round(t.length / 1024) + ' KB'); }, function(){
      var r = document.createRange(); r.selectNodeContents(klog); var s = getSelection(); s.removeAllRanges(); s.addRange(r);
      done(document.execCommand('copy') ? 'Copied' : 'Select and copy by hand'); s.removeAllRanges();
    });
  });
  function conSend(line){
    var d = D.device(); if(!d) return Promise.resolve();
    var b = new TextEncoder().encode(line); if(b.length > 62) b = b.subarray(0, 62);
    var out = new Uint8Array(64); out[0] = 3; out[1] = b.length; out.set(b, 2);
    return d.sendReport(0, out);
  }
  $('conForm').addEventListener('submit', function(ev){
    ev.preventDefault();
    var line = $('con').value.trim(); if(!line) return;
    klogAppend('> ' + line + '\n'); $('con').value = '';
    conSend(line).catch(function(e){ say('Console send failed: ' + e.message); });
  });
  $('flash').addEventListener('click', function(){
    klogAppend('> fido bootloader\n');
    conSend('fido bootloader').then(function(){ say('Flash mode sent. The KEY restarts on its flashing port; run the upload now, or power it off and on to cancel.'); })
      .catch(function(e){ say('Flash mode failed: ' + e.message); });
  });

  // bench: the probe's raw ping (single report, not framed)
  $('ping10').addEventListener('click', function(){
    var d = D.device(); if(!d) return;
    var ok = 0, times = [], i = 0;
    function one(){
      if(i++ === 10){ times.sort(function(a, b){ return a - b; }); say('10 pings: ' + ok + ' ok, median ' + (times[5] || '-') + ' ms'); return; }
      var out = new Uint8Array(64); out[0] = 1; var n = crypto.getRandomValues(new Uint8Array(8)); out.set(n, 1);
      var t0 = performance.now(), done = false;
      function h(e){ var b = new Uint8Array(e.data.buffer); if(b[0] !== 0x81) return; d.removeEventListener('inputreport', h); done = true;
        if(F.hex(b.slice(9, 17)) === F.hex(n)){ ok++; times.push(+(performance.now() - t0).toFixed(1)); } one(); }
      d.addEventListener('inputreport', h); d.sendReport(0, out);
      setTimeout(function(){ if(!done){ d.removeEventListener('inputreport', h); one(); } }, 1000);
    }
    one();
  });
})();
