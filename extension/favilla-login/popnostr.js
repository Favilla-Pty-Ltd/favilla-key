// popnostr.js - the pop-up on a Nostr website (issue #185): what is being asked while the KEY waits for a press, and
// the identity this site is signed in with. The answer is always on the KEY: nothing here can allow or sign.
(function(){
  'use strict';
  var $ = function(id){ return document.getElementById(id); }, now = null;
  function draw(n){
    now = n; $('nosnow').hidden = !n; $('home').hidden = !!n; if(!n) return;
    var bad = n.state === 'say';
    $('nhost').textContent = n.host; $('nfav').textContent = n.host.charAt(0);
    $('nwhat').textContent = n.state === 'connect' ? 'wants to sign in with your KEY' : n.what || 'wants to use your KEY';
    $('ntext').hidden = !n.text || n.state === 'connect'; $('ntext').textContent = n.text;
    $('nwait').hidden = bad; $('nerr').hidden = !bad; $('nerr').textContent = n.say;
    $('nsay').textContent = n.state === 'connect' ? 'If it shows this site, press ENTER.' : 'Press ENTER to sign.';
    $('nstop').textContent = bad ? 'Close' : 'Stop';
  }
  $('nstop').addEventListener('click', function(){
    var bad = now && now.state === 'say';
    (bad ? chrome.storage.session.remove('nostrNow') : chrome.runtime.sendMessage({ type: 'favilla-nostr-stop' })).then(function(){ window.close(); }, function(){ window.close(); });
  });
  if(!chrome.storage.session) return;
  chrome.storage.session.get('nostrNow').then(function(v){
    var n = v.nostrNow; if(n && Date.now() - n.at < 120000) draw(n);
    if(n) chrome.action.setBadgeText({ text: '', tabId: n.tab }).catch(function(){});
  });
  chrome.storage.onChanged.addListener(function(c, area){
    if(area !== 'session' || !c.nostrNow) return;
    if(c.nostrNow.newValue) draw(c.nostrNow.newValue); else if(now) window.close();   // done: out of the way
  });

  // npub (NIP-19)
  var A = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  function poly(v){ var G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3], c = 1; v.forEach(function(x){ var b = c >>> 25; c = ((c & 0x1ffffff) << 5) ^ x; for(var i = 0; i < 5; i++) if((b >>> i) & 1) c ^= G[i]; }); return c; }
  function npub(hex){
    var d = [], acc = 0, bits = 0, i;
    for(i = 0; i < 64; i += 2){ acc = ((acc << 8) | parseInt(hex.substr(i, 2), 16)) & 0xfff; bits += 8; while(bits >= 5){ bits -= 5; d.push((acc >> bits) & 31); } }
    if(bits) d.push((acc << (5 - bits)) & 31);
    var h = 'npub'.split('').map(function(c){ return c.charCodeAt(0); }), pre = h.map(function(c){ return c >> 5; }).concat([0], h.map(function(c){ return c & 31; }));
    var c = poly(pre.concat(d, [0, 0, 0, 0, 0, 0])) ^ 1; for(i = 0; i < 6; i++) d.push((c >>> (5 * (5 - i))) & 31);
    return 'npub1' + d.map(function(x){ return A[x]; }).join('');
  }
  window.__favillaNpub = npub;
  chrome.tabs.query({ active: true, currentWindow: true }).then(function(t){
    var u; try { u = new URL(t[0].url); } catch(e){ return; }
    var host = u.host.replace(/^www\./i, '').toLowerCase();
    return chrome.storage.local.get('nsites').then(function(v){
      var s = v.nsites && Object.prototype.hasOwnProperty.call(v.nsites, host) ? v.nsites[host] : null; if(!s) return;
      var n = npub(s.owner);
      $('nostr').hidden = false; $('npub').textContent = n.slice(0, 11) + '\u2026' + n.slice(-6);
      if(s.off){ $('nmsg').hidden = false; $('nmsg').textContent = 'Private messages are off for this site. To turn them on, on your KEY: NOSTR, Apps, ' + host + ', Messages.'; }
      $('ncopy').addEventListener('click', function(){ navigator.clipboard.writeText(n).then(function(){ $('ncopy').textContent = 'Copied'; setTimeout(function(){ $('ncopy').textContent = 'Copy'; }, 1500); }); });
      $('nforget').addEventListener('click', function(){
        $('nforget').disabled = true;
        chrome.runtime.sendMessage({ type: 'favilla-nostr-forget', host: host }).then(function(r){
          $('nforget').hidden = true; $('nstat').textContent = r && r.key ? 'Disconnected, here and on your KEY.' : 'Disconnected here. Remove it on the KEY too: NOSTR, Apps.';
        });
      });
    });
  }).catch(function(){});
})();
