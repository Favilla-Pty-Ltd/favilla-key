// Notifications: several followers grouped in one row are each listed under it, and each opens their own profile.
const { chromium } = require('playwright'); const path = require('path');
const html = path.resolve(__dirname, '../../src/pwa.html'); const shot = process.argv[2];
let bad = 0; const ok = (c, m) => { console.log((c ? '  ok   ' : '  FAIL ') + m); if (!c) bad++; };
(async () => {
  const b = await chromium.launch(); const pg = await b.newPage({ viewport: { width: 390, height: 844 } });
  const errs = []; pg.on('pageerror', e => errs.push(String(e))); pg.on('console', m => { if (m.type() === 'error' && /Content Security Policy/i.test(m.text())) errs.push(m.text()); });
  await pg.route(/^(https?|wss?):/, r => r.abort());
  await pg.goto('file://' + html); await pg.waitForTimeout(1500);
  const r = await pg.evaluate(() => {
    const now = Math.floor(Date.now() / 1000), pk = i => String(i).repeat(64).slice(0, 64), names = ['Ada', 'Bo', 'Mika', 'Sol', 'Wren'];
    names.forEach((n, i) => { state.profiles[pk(i + 1)] = { name: n }; });
    _notifsState.events = names.map((n, i) => ({ id: pk(i + 1).replace(/./, 'a'), kind: 3, pubkey: pk(i + 1), created_at: now - 7200 - i * 5400, tags: [], content: '' }))
      .concat([{ id: 'b'.repeat(64), kind: 3, pubkey: pk(9), created_at: now - 80 * 3600, tags: [], content: '' }]);   // an older, single follower: its own row
    _notifsState.filter = 'all';
    document.querySelectorAll('.section,section').forEach(s => s.classList.remove('active')); const sec = document.getElementById('section-notifs'); if (sec) { sec.classList.add('active'); sec.style.display = 'block'; }
    renderNotifications();
    const opened = []; window.openUserProfilePage = p => opened.push(p);
    const rows = [...document.querySelectorAll('#notifs-list .nx-row')], fol = [...rows[0].querySelectorAll('.nx-fol-row')];
    fol[3].querySelector('.notif-nm').click(); fol[1].querySelector('.nx-av').click(); rows[0].querySelector('.nx-line').click();
    return { rows: rows.length, line: rows[0].querySelector('.nx-line').textContent, fol: fol.map(f => f.querySelector('.notif-nm').textContent), times: fol.map(f => f.querySelector('.nx-time').textContent),
      single: rows[1].querySelectorAll('.nx-fol-row').length, opened, pks: [pk(4), pk(2), pk(1)] };
  });
  ok(errs.length === 0, 'the page loads with no script or CSP error' + (errs[0] ? ': ' + errs[0].slice(0, 120) : ''));
  ok(r.rows === 2 && /Ada, Bo and 3 others followed you/.test(r.line), 'five recent followers are one row: ' + r.line.trim().slice(0, 50));
  ok(r.fol.join() === 'Ada,Bo,Mika,Sol,Wren', 'each of the five is listed under it by name: ' + r.fol.join(', '));
  ok(new Set(r.times).size > 1, 'each with their own time: ' + r.times.join(' '));
  ok(r.single === 0, 'a single follower keeps the plain row, with no list');
  ok(r.opened[0] === r.pks[0] && r.opened[1] === r.pks[1], 'tapping a name or a picture in the list opens that person\'s profile');
  ok(r.opened[2] === r.pks[2] && r.opened.length === 3, 'tapping the row itself still opens the newest follower, once per tap');
  if (shot) await pg.locator('#notifs-list').screenshot({ path: shot });
  await b.close(); console.log(bad ? bad + ' FAILED' : 'FOLLOWS PASSED'); process.exit(bad ? 1 : 0);
})();
