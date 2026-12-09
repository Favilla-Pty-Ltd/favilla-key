// The room for the nonce (docs/PQSB_SPLIT.md 4.9) on the page itself: a search finds only nonces inside the room,
// on the processor's workers and on the graphics card, and a payment with no spend in the room ends with a
// plain message, not a search that never stops.
const { chromium } = require('playwright'); const t = require('./tlib.js'); const V = require('../vectors_tags.json'); const C = require('./core_node.js');
(async () => { const b = await chromium.launch({ args: ['--enable-unsafe-webgpu', '--enable-features=Vulkan', '--use-angle=swiftshader', '--use-webgpu-adapter=swiftshader'] }); const p = await t.page(b);
  const L = C.parseLock(C.unhex(V.fvpl_hex)), outs = V.outputs.map(o => [o.value, o.spk_hex]);
  try {
  for (const gpu of [false, true]) {
    if (gpu && !(await p.evaluate(() => !!navigator.gpu))) { console.log('  (no graphics card in this browser: the card is tried by gputest.js)'); continue; }
    const r = await p.evaluate(a => __vault.run(...a), [V.fvpl_hex, V.funding.txid_internal_hex, V.funding.vout, V.funding.amount, outs, gpu]);
    t.ok(!!r.found && C.nonceAllowed(L, r.found.seq, r.found.lt), (gpu ? 'graphics card' : 'processor workers') + ': the spend found is inside the room (nonce ' + (r.found ? C.nonceIndex(r.found.seq, r.found.lt) : '?') + ' of ' + C.nonceRoom(L) + ')');
    // 59,761 sats to the vector's first address, one output: no transaction in the room passes (found by a search over 240 payments)
    const none = await p.evaluate(a => __vault.run(...a), [V.fvpl_hex, V.funding.txid_internal_hex, V.funding.vout, V.funding.amount, [[59761, outs[0][1]]], gpu]);
    t.ok(!!none.failed && /No spend in the room/.test(none.failed), (gpu ? 'graphics card' : 'processor workers') + ': a payment with no spend in the room ends with: ' + (none.failed || JSON.stringify(none)).slice(0, 60)); }
  } catch (e) { t.ok(false, 'stopped: ' + e.message.slice(0, 200)); }
  await b.close(); console.log(t.fails() ? t.fails() + ' FAILED' : 'ROOM PASSED'); process.exit(t.fails() ? 1 : 0); })();
