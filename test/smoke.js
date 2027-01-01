// Browser smoke test. Needs playwright-core and an installed Edge/Chrome:
//   NODE_PATH=<dir with playwright-core> node test/smoke.js
const path = require('path');
const { chromium } = require('playwright-core');
const zlib = require('zlib');

function psd(w, h) { // 8-bit RGB, raw composite: red/green gradient
  const hdr = Buffer.alloc(26); hdr.write('8BPS', 0); hdr.writeUInt16BE(1, 4);
  hdr.writeUInt16BE(3, 12); hdr.writeUInt32BE(h, 14); hdr.writeUInt32BE(w, 18); hdr.writeUInt16BE(8, 22); hdr.writeUInt16BE(3, 24);
  const z = Buffer.alloc(12); // color mode, image resources, layer/mask lengths = 0
  const comp = Buffer.alloc(2); // raw
  const px = Buffer.alloc(w * h * 3);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { px[y * w + x] = 255 - x * 4; px[w * h + y * w + x] = x * 4; px[2 * w * h + y * w + x] = 0; }
  return Buffer.concat([hdr, z, comp, px]);
}
function crc32(b) { let c, t = [], r = 0xffffffff; for (let n = 0; n < 256; n++) { c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } for (const x of b) r = t[(r ^ x) & 255] ^ (r >>> 8); return (r ^ 0xffffffff) >>> 0; }
function png() {
  const chunk = (t, d) => { const l = Buffer.alloc(4); l.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t), d]); const c = Buffer.alloc(4); c.writeUInt32BE(crc32(td)); return Buffer.concat([l, td, c]); };
  const ih = Buffer.alloc(13); ih.writeUInt32BE(2, 0); ih.writeUInt32BE(2, 4); ih[8] = 8; ih[9] = 2;
  const raw = Buffer.from([0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 0, 255, 0, 0].slice(0, 14));
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ih), chunk('IDAT', zlib.deflateSync(Buffer.from([0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0]))), chunk('IEND', Buffer.alloc(0))]);
}

(async () => {
  const browser = await chromium.launch({ channel: 'msedge' });
  const page = await browser.newPage();
  const bad = [], reqs = [];
  page.on('console', m => { if (m.type() === 'error') bad.push(m.text()); });
  page.on('pageerror', e => bad.push(String(e)));
  page.on('request', r => { if (!r.url().startsWith('file:') && !r.url().startsWith('blob:') && !r.url().startsWith('data:')) reqs.push(r.url()); });
  await page.goto('file://' + path.resolve(__dirname, '..', 'index.html').replace(/\\/g, '/'));
  const files = [
    ['photo.psd', psd(64, 32)], ['pic.png', png()], ['notes.txt', Buffer.from('hello\nworld')],
    ['holiday.jpg', Buffer.concat([Buffer.from('MZ'), Buffer.alloc(200)])],
  ].map(([name, buf]) => ({ name, buffer: buf }));
  await page.setInputFiles('#pick', files);
  await page.waitForSelector('.row.sel');
  await page.waitForTimeout(800);
  const rows = await page.$$eval('.row', r => r.map(x => x.textContent));
  const out = { rows };
  for (const n of [0, 1, 2, 3]) {
    await page.click(`.row:nth-child(${n + 1})`);
    await page.waitForTimeout(500);
    out['sel' + n] = { head: await page.textContent('#filehead'), pane: (await page.textContent('#pane')).slice(0, 160), canvasOrImg: await page.$$eval('#pane img, #pane canvas', e => e.length) };
  }
  await page.click('#tabs button:nth-child(3)'); await page.waitForTimeout(800);
  out.hash = (await page.textContent('#pane')).slice(0, 200);
  // real drag/drop of a nested folder via DataTransfer is not simulable with entries; see README.
  console.log(JSON.stringify(out, null, 1));
  const fails = [];
  const expect = (c, m) => { if (!c) fails.push(m); };
  expect(out.rows.length === 4, 'four rows listed');
  expect(out.sel0.canvasOrImg >= 1, 'PSD shows a rendered preview');
  expect(out.sel1.canvasOrImg >= 1, 'PNG shows an image');
  expect(/hello/.test(out.sel2.pane), 'text file content shown');
  expect(/⛔|executable|Windows|PE/i.test(out.sel3.head) && /danger|⛔/.test(out.sel3.head + ''), 'PE named .jpg shows a danger warning');
  expect(/[0-9a-f]{64}/.test(out.hash), 'SHA-256 hash shown');
  if (fails.length) console.log('ASSERTION FAILURES:', fails);
  console.log('console/page errors:', bad, 'network requests:', reqs);
  await browser.close();
  process.exit(bad.length || reqs.length || fails.length ? 1 : 0);
})();
