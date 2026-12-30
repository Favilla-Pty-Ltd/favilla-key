// nip07.js - window.nostr for Nostr websites (NIP-07; issue #185). Runs in the page itself, so it holds
// nothing: every call is handed to nip07cs.js, and the KEY decides. Put in only while this browser is paired and
// "Sign in to Nostr websites" is on (nip07bg.js). Another signer that is already here is left alone.
(function(){
  'use strict';
  if(window.top !== window || window.nostr || !window.isSecureContext || !('hid' in navigator)) return;
  var n = 0, waiting = {}, TAG = 'favilla-nostr';
  window.addEventListener('message', function(e){
    var d = e.data;
    if(e.source !== window || !d || d.tag !== TAG || d.dir !== 'back' || !waiting[d.id]) return;
    var w = waiting[d.id]; delete waiting[d.id];
    if(d.ok) w[0](d.v); else w[1](new Error(d.e || 'Favilla KEY: no answer'));
  });
  function call(m, p){
    return new Promise(function(res, rej){
      var id = ++n, msg;
      waiting[id] = [res, rej];
      try { msg = JSON.parse(JSON.stringify(p)); } catch(e){ delete waiting[id]; rej(new Error('Favilla KEY: that cannot be signed')); return; }
      window.postMessage({ tag: TAG, dir: 'ask', id: id, m: m, p: msg }, window.location.origin);
    });
  }
  var two = function(name){ return function(pubkey, text){ return call(name, [pubkey, text]); }; };
  var api = {
    getPublicKey: function(){ return call('get_public_key', []); },
    signEvent: function(ev){ return call('sign_event', [ev]); },
    getRelays: function(){ return Promise.resolve({}); },
    nip04: Object.freeze({ encrypt: two('nip04_encrypt'), decrypt: two('nip04_decrypt') }),
    nip44: Object.freeze({ encrypt: two('nip44_encrypt'), decrypt: two('nip44_decrypt') })
  };
  Object.defineProperty(window, 'nostr', { value: Object.freeze(api), configurable: true, writable: true, enumerable: true });
})();
