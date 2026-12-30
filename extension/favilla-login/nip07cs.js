// nip07cs.js - carries window.nostr calls (nip07.js) to the extension and back. The site is never taken from
// the page: nip07bg.js reads it from the browser's own record of the tab.
(function(){
  'use strict';
  if(window.top !== window) return;
  var TAG = 'favilla-nostr';
  function back(id, r){ window.postMessage({ tag: TAG, dir: 'back', id: id, ok: !!r.ok, v: r.v, e: r.e }, window.location.origin); }
  window.addEventListener('message', function(e){
    var d = e.data;
    if(e.source !== window || !d || d.tag !== TAG || d.dir !== 'ask' || typeof d.id !== 'number' || typeof d.m !== 'string' || !Array.isArray(d.p)) return;
    try {
      chrome.runtime.sendMessage({ type: TAG, m: d.m, p: d.p }).then(function(r){ back(d.id, r || { e: 'Favilla KEY: no answer' }); },
        function(){ back(d.id, { e: 'Favilla KEY: no answer. Refresh the page.' }); });
    } catch(x){ back(d.id, { e: 'Favilla KEY was updated. Refresh the page.' }); }
  });
})();
