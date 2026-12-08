// Picking a video: the page shows it, reads the KEY's moving code from it by itself, and writes each part's text
// into the box. A video with only half the parts keeps them; a second video adds the rest.
const { chromium } = require('playwright'); const fs = require('fs'); const { execFileSync } = require('child_process');
const C = require('./core_node.js'); const V = require('../vectors.json'); const t = require('./tlib.js'); const ok = t.ok;
const qrg = require('./libs/node_modules/qrcode-generator/qrcode.js');
const T = __dirname + '/t/video'; fs.mkdirSync(T, { recursive: true });
function video(name, parts) {
  const dir = T + '/' + name; fs.rmSync(dir, { recursive: true, force: true }); fs.mkdirSync(dir); let k = 0;
  for (let pass = 0; pass < 2; pass++) for (const p of parts) { const q = qrg(0, 'L'); q.addData(p, 'Alphanumeric'); q.make();
    fs.writeFileSync(`${dir}/f${String(k++).padStart(4, '0')}.gif`, Buffer.from(q.createDataURL(4, 8).split(',')[1], 'base64')); }
  execFileSync('python3', ['-c', `import glob\nfrom PIL import Image\nfor f in glob.glob('${dir}/*.gif'): Image.open(f).convert('L').save(f[:-4] + '.png')`]);
  execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-framerate', '10/3', '-i', dir + '/f%04d.png', '-vf', 'scale=w=440:h=440:force_original_aspect_ratio=decrease,pad=640:480:(ow-iw)/2:(oh-ih)/2:white,format=yuv420p', '-r', '15', '-c:v', 'libvpx', '-b:v', '2M', T + '/' + name + '.webm']);
  return T + '/' + name + '.webm';
}
(async () => {
  const parts = t.multipart(C.unhex(V.fvpl_hex));
  const first = video('first', parts.slice(0, 7)), rest = video('rest', parts.slice(7));
  const b = await chromium.launch(); const pg = await t.page(b);
  await pg.click('#addVault'); await pg.setInputFiles('#scFile', first);
  await pg.waitForSelector('#scBox video', { timeout: 10000 }); ok(await pg.isVisible('#scBox video'), 'the picked video is shown in the scanner');
  await pg.waitForFunction(() => /parts\. The parts read are kept/.test(document.getElementById('scMsg').textContent), null, { timeout: 120000 });
  const lines = (await pg.inputValue('#scText')).split('\n');
  ok(lines.length === 7 && lines.every((l, i) => l === parts[i]), `a video with half the code: the box holds its 7 parts in order, and says the rest are missing`);
  await pg.setInputFiles('#scFile', rest);
  await pg.waitForSelector('#vChip', { timeout: 120000 });
  await pg.waitForFunction(() => document.getElementById('main').textContent.includes('Vault 7 · level 64'), null, { timeout: 5000 }).catch(() => {});
  ok((await pg.textContent('main')).includes('Vault 7 · level 64'), `a second video adds the other ${parts.length - 7}: the vault is added`);
  await b.close(); console.log(t.fails() ? t.fails() + ' FAILED' : 'VIDEO PASSED'); process.exit(t.fails() ? 1 : 0);
})();
