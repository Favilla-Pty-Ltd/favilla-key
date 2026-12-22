// The wallet's live camera reading the simulator's own moving code, as one phone reads another's screen:
// Chromium's fake camera plays a recording of the simulator, clean and then degraded the way a hand-held phone
// camera sees a screen (small in the view, tilted, soft, over-exposed, noisy).
//   node camsimtest.js            every feed must be read
//   node camsimtest.js report     only report the times
const { chromium } = require('playwright'); const fs = require('fs'); const { execFileSync } = require('child_process');
const t = require('./tlib.js'); const T = __dirname + '/t/camsim'; fs.rmSync(T, { recursive: true, force: true }); fs.mkdirSync(T, { recursive: true });
const FEEDS = { clean: 'scale=-1:900,pad=1280:960:(ow-iw)/2:(oh-ih)/2:color=gray',
  small: 'scale=-1:620,pad=1280:960:(ow-iw)/2:(oh-ih)/2:color=0x303030',
  soft: 'scale=-1:700,gblur=sigma=1.6,pad=1280:960:(ow-iw)/2:(oh-ih)/2:color=0x202020,noise=alls=12:allf=t',
  bright: 'scale=-1:700,eq=brightness=0.22:contrast=1.5,gblur=sigma=1.3,pad=1280:960:(ow-iw)/2:(oh-ih)/2:color=0x202020,noise=alls=10:allf=t',
  tilted: 'scale=-1:700,rotate=7*PI/180:c=0x202020:ow=rotw(7*PI/180):oh=roth(7*PI/180),gblur=sigma=1.2,pad=1280:960:(ow-iw)/2:(oh-ih)/2:color=0x202020,noise=alls=10:allf=t' };
(async () => {
  let b = await chromium.launch(); const S = await t.page(b, { viewport: { width: 390, height: 844 } }); let bad = 0;
  await S.click('#simOpen'); await S.fill('#simWords', 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'); await S.click('#simRestore'); await S.click('[data-pick="LockV2"]'); await S.click('#simShow'); await S.waitForSelector('#simLockQr img');
  const n = +(await S.evaluate(() => document.querySelector('#simLockQr .cap').textContent)).match(/of (\d+)/)[1];
  for (let i = 0; i < 200; i++) { await S.screenshot({ path: `${T}/f${String(i).padStart(3, '0')}.png` }); await S.waitForTimeout(55); }   // about 10 a second, 20 s
  await b.close();
  for (const [name, vf] of Object.entries(FEEDS)) {
    execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-framerate', '10', '-i', `${T}/f%03d.png`, '-vf', vf, '-pix_fmt', 'yuv420p', `${T}/${name}.y4m`]);
    b = await chromium.launch({ args: ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream', `--use-file-for-fake-video-capture=${T}/${name}.y4m`] });
    const W = await t.page(b, { viewport: { width: 390, height: 844 } }); await W.click('#addVault'); const t0 = Date.now(); let read = false, got = '';
    for (let i = 0; i < 180 && !read; i++) { [got, read] = await W.evaluate(() => [document.getElementById('scMsg').textContent, !!document.getElementById('vChip')]); if (!read) await W.waitForTimeout(250); }
    console.log((read ? '  ok   ' : '  FAIL ') + `${name}: ` + (read ? `all ${n} parts in ${((Date.now() - t0) / 1000).toFixed(1)} s` : `not read in 45 s (${got || 'no part'})`)); if (!read) bad++;
    await b.close(); fs.unlinkSync(`${T}/${name}.y4m`);
  }
  fs.rmSync(T, { recursive: true, force: true });
  console.log(bad ? bad + ' FAILED' : 'CAMERA TO SCREEN PASSED'); process.exit(bad && process.argv[2] !== 'report' ? 1 : 0);
})();
