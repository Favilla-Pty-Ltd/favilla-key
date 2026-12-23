// linkio.js - what the pop-up (phone.js) and the page by page session (linksession.js) share:
// one relay line, the two functions run beside the page, and the camera form of the QR.
(function(root){
  'use strict';
  var L = root.FavillaLink;
  // Subscribed, and subscribed again if the line drops. up() is called at the relay's EOSE, when it
  // is really listening: these events are not kept by relays, so a hello sent before that is lost.
  L.Relay = function(name, filter, up, got){
    var ws = null, dead = false, timer = 0, queue = [], self = { name: name, ready: false };
    function dial(){
      if(dead) return;
      try { ws = new WebSocket('wss://' + name); } catch(e){ return; }
      ws.onopen = function(){ ws.send(JSON.stringify(['REQ', 'bl', filter])); queue.splice(0).forEach(function(q){ if(Date.now() - q.at < 20000) ws.send(q.m); }); };
      ws.onmessage = function(m){
        var j; try { j = JSON.parse(m.data); } catch(e){ return; }
        if(!Array.isArray(j)) return;
        if(j[0] === 'EOSE' && j[1] === 'bl'){ self.ready = true; up(self); }
        else if(j[0] === 'EVENT' && j[1] === 'bl') got(j[2]);
        else if(j[0] === 'CLOSED' && j[1] === 'bl') self.ready = false;
      };
      ws.onclose = function(){ self.ready = false; if(!dead){ clearTimeout(timer); timer = setTimeout(dial, 1500); } };
      ws.onerror = function(){};
    }
    self.send = function(ev){ var m = JSON.stringify(['EVENT', ev]); if(ws && ws.readyState === 1) ws.send(m); else if(!dead) queue.push({ m: m, at: Date.now() }); };
    self.close = function(){ dead = true; clearTimeout(timer); try { if(ws) ws.close(); } catch(e){} };
    dial();
    return self;
  };
  // Both run in the extension's own world beside content.js, never in the page's.
  L.pageInfo = function(){ var c = window.__favillaContent; return c && c.linkInfo ? c.linkInfo() : null; };
  // 0.7.1: is a sign-in still going on in front of the owner? A password box, a code box, or a page
  // that talks of a second step (choose SMS or app: it has no box yet). A loading page counts as yes.
  // 0.7.3: only headings on show count; a one-page site keeps its other steps in the page, hidden (mail.favillakey.io).
  L.pageBusy = function(){
    var c = window.__favillaContent; if(!c || !c.linkInfo || document.readyState === 'loading') return true;
    var i = c.linkInfo(); if(i.boxes || i.code) return true;
    var t = location.pathname + ' ' + document.title + ' ' + Array.prototype.filter.call(document.querySelectorAll('h1,h2'), function(h){ return h.getClientRects().length && getComputedStyle(h).visibility !== 'hidden'; }).slice(0, 6).map(function(h){ return h.textContent.slice(0, 120); }).join(' ');
    return /verif|two.?(step|factor)|2.?step|\b2fa\b|\bmfa\b|\botp\b|passcode|authenticator|security code|one.?time|challenge/i.test(t);
  };
  L.pageFill = function(d){
    if(location.hostname.replace(/^www\./i, '') !== d.host) return { moved: true };   // the tab went to another site: nothing is filled
    if(location.protocol !== 'https:' && !/^(localhost|127\.0\.0\.1)$/.test(location.hostname)) return { moved: true };
    var c = window.__favillaContent; return c && c.linkFill ? c.linkFill(d) : { filled: 0 };
  };
  L.inPage = function(tab, func, args){
    return chrome.scripting.executeScript({ target: { tabId: tab }, func: func, args: args || [] }).then(function(r){ return r && r[0] ? r[0].result : null; });
  };
  L.camera = function(uri){ return 'https://favillakey.io/link/#' + uri.slice('favilla:link?'.length); };
  // The camera QR and page by page need the phone apps of issues #144 and #145; older ones refuse
  // both. On since 0.7.2: the owner's bench passed on both phones (22 Dec 2026). Options can turn it off.
  L.NEXT = true;
  L.next = function(){ return chrome.storage.local.get('linkNext').then(function(v){ return typeof v.linkNext === 'boolean' ? v.linkNext : L.NEXT; }); };
})(typeof self !== 'undefined' ? self : globalThis);
