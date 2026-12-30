// linkopts.js - Settings: the phone link's relays, and forgetting this browser's link key (issue #136).
(function(){
  'use strict';
  var DEF = ['nos.lol', 'relay.damus.io', 'relay.primal.net'], $ = function(id){ return document.getElementById(id); };
  function say(t, bad){ $('relayhint').textContent = t; $('relayhint').classList.toggle('bad', !!bad); }
  function load(){ return chrome.storage.local.get('linkRelays').then(function(v){ $('relays').value = (Array.isArray(v.linkRelays) && v.linkRelays.length ? v.linkRelays : DEF).join('\n'); }); }
  $('relaysave').addEventListener('click', function(){
    var list = $('relays').value.split(/[\s,]+/).map(function(x){ return x.trim().toLowerCase().replace(/^wss:\/\//, '').replace(/\/+$/, ''); }).filter(Boolean);
    list = list.filter(function(x, i){ return list.indexOf(x) === i; });
    var bad = list.filter(function(x){ return !window.FavillaLink.RELAY.test(x); });
    if(!list.length){ say('Give at least one relay, or use the defaults.', true); return; }
    if(list.length > 4){ say('4 relays at most.', true); return; }
    if(bad.length){ say('Not a relay address: ' + bad[0] + '. Use a name like nos.lol, with no path.', true); return; }
    chrome.storage.local.set({ linkRelays: list }).then(load).then(function(){ say('Saved.'); });
  });
  $('relayreset').addEventListener('click', function(){ chrome.storage.local.remove('linkRelays').then(load).then(function(){ say('Back to the defaults.'); }); });
  $('linkforget').addEventListener('click', function(){
    chrome.storage.local.remove('linkKey').then(function(){ $('forgethint').textContent = 'Done. Your phone will see this browser as a new one. On the phone, forget the old one: Paired browsers.'; });
  });
  window.FavillaLink.next().then(function(v){ $('linknext').checked = v; });
  $('linknext').addEventListener('change', function(){ chrome.storage.local.set({ linkNext: $('linknext').checked }); });
  load();
})();
