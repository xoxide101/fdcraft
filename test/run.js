'use strict';
// Run: node test/run.js   (no dependencies)
const assert = require('assert');
const crypto = require('crypto');
const H = require('../js/hash.js');
const D = require('../js/detect.js');

let pass = 0, fail = 0;
const pending = [];
function t(name, fn) {
  const done = () => { pass++; console.log('ok   ' + name); };
  const bad = e => { fail++; console.log('FAIL ' + name + '\n     ' + (e && e.message)); };
  try { const r = fn(); if (r && r.then) pending.push(r.then(done, bad)); else done(); } catch (e) { bad(e); }
}
const B = (...a) => Uint8Array.from(a);
const ascii = s => Uint8Array.from(Buffer.from(s, 'latin1'));
function cat(...parts) { return Uint8Array.from(Buffer.concat(parts.map(p => Buffer.from(p)))); }
function pad(u8, n) { const o = new Uint8Array(n); o.set(u8); return o; }

// ---- hashes: compare with Node crypto across boundary lengths
t('hashes match node crypto for many lengths', () => {
  for (const len of [0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 1000, 70000]) {
    const buf = crypto.randomBytes(len);
    const u = new Uint8Array(buf);
    const h = H.hashBytes(u);
    for (const a of ['md5', 'sha1', 'sha256']) assert.strictEqual(h[a], crypto.createHash(a).update(buf).digest('hex'), a + ' len ' + len);
  }
});
t('sha256 NIST "abc"', () => assert.strictEqual(H.hashBytes(ascii('abc'), ['sha256']).sha256, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'));
t('crc32 "123456789"', () => assert.strictEqual(H.hashBytes(ascii('123456789'), ['crc32']).crc32, 'cbf43926'));
t('chunked update equals one-shot', () => {
  const buf = crypto.randomBytes(4 * 1024 * 1024 + 4097);
  const s = H.ALGOS; const one = H.hashBytes(new Uint8Array(buf));
  // chunked path via hashBlob
  const blob = new Blob([buf]);
  return H.hashBlob(blob).then(r => assert.deepStrictEqual(r, one));
});

// ---- detection
const an = (bytes, name, size) => D.analyzeBytes(bytes, name, size === undefined ? bytes.length : size);
const PNG = B(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13);
t('PNG detected, matches ext', () => { const r = an(PNG, 'a.png'); assert.strictEqual(r.id, 'png'); assert.strictEqual(r.warnings.length, 0); });
t('PNG named .jpg warns', () => { const r = an(PNG, 'a.jpg'); assert.strictEqual(r.id, 'png'); assert(r.warnings.some(w => w.level === 'warn' && /does not match/.test(w.text))); });
t('PE named .jpg is danger', () => {
  const pe = pad(B(0x4d, 0x5a), 0x100); pe[0x3c] = 0x80; pe.set(B(0x50, 0x45, 0, 0, 0x64, 0x86), 0x80);
  const r = an(pe, 'photo.jpg'); assert.strictEqual(r.category, 'executable'); assert(r.typeName.includes('x64'));
  assert(r.warnings.some(w => w.level === 'danger'));
});
t('double extension + RTLO flagged', () => {
  assert(an(PNG, 'invoice.pdf.exe').warnings.some(w => /Double extension/.test(w.text)));
  assert(an(PNG, 'x\u202Egpj.exe').warnings.some(w => /bidi/.test(w.text)));
});
t('RIFF sub-types', () => {
  const r = (t4) => an(pad(cat(ascii('RIFF'), B(0, 0, 0, 0), ascii(t4)), 32), 'f');
  assert.strictEqual(r('WEBP').id, 'webp'); assert.strictEqual(r('WAVE').id, 'wav');
  assert.strictEqual(r('AVI ').id, 'avi'); assert.strictEqual(r('CDRX').id, 'cdr'); assert.strictEqual(r('cdr6').id, 'cdr');
});
t('ftyp brands', () => {
  const f = (b) => an(pad(cat(B(0, 0, 0, 24), ascii('ftyp' + b)), 32), 'f');
  assert.strictEqual(f('heic').id, 'heic'); assert.strictEqual(f('isom').id, 'mp4'); assert.strictEqual(f('M4A ').id, 'm4a');
});
function zipEntry(name, data) { const h = pad(B(20, 0), 22); h[14] = data.length; h[18] = data.length; return cat(B(0x50, 0x4b, 3, 4), h, B(name.length, 0, 0, 0), ascii(name), ascii(data)); }
t('ZIP flavours', () => {
  assert.strictEqual(an(cat(zipEntry('[Content_Types].xml', 'x'), zipEntry('word/document.xml', 'x')), 'a.docx').id, 'docx');
  assert.strictEqual(an(cat(zipEntry('[Content_Types].xml', 'x'), zipEntry('xl/workbook.xml', 'x')), 'a.xlsx').id, 'xlsx');
  assert.strictEqual(an(zipEntry('mimetype', 'application/epub+zip'), 'a.epub').id, 'epub');
  assert.strictEqual(an(zipEntry('mimetype', 'application/vnd.oasis.opendocument.text'), 'a.odt').id, 'odf');
  assert.strictEqual(an(zipEntry('a.txt', 'hi'), 'a.zip').id, 'zip');
  assert.strictEqual(an(zipEntry('content/riffData.cdr', 'x'), 'a.cdr').id, 'cdr-zip');
  assert.strictEqual(an(zipEntry('a.txt', 'hi'), 'renamed.docx').warnings.length, 1);
});
t('PDF vs Illustrator', () => {
  assert.strictEqual(an(ascii('%PDF-1.5\n1 0 obj'), 'a.pdf').id, 'pdf');
  assert.strictEqual(an(ascii('%PDF-1.5\n%Adobe Illustrator'), 'a.ai').id, 'ai');
});
t('PSD/PSB', () => { assert.strictEqual(an(pad(B(0x38, 0x42, 0x50, 0x53, 0, 1), 30), 'a.psd').id, 'psd'); assert(an(pad(B(0x38, 0x42, 0x50, 0x53, 0, 2), 30), 'a.psb').typeName.includes('PSB')); });
t('text kinds', () => {
  assert.strictEqual(an(ascii('{"a":1}'), 'a.json').id, 'json');
  assert.strictEqual(an(ascii('<svg xmlns="http://www.w3.org/2000/svg"/>'), 'a.svg').id, 'svg');
  assert.strictEqual(an(ascii('<!DOCTYPE html><html>'), 'a.html').id, 'html');
  assert.strictEqual(an(ascii('hello world\n'), 'a.txt').category, 'text');
  assert.strictEqual(an(ascii('print(1)\n'), 'a.py').typeName, 'Python source');
  assert(an(ascii('just text'), 'a.png').warnings.some(w => w.level === 'warn'));
});
t('empty, unknown, tiny and garbage inputs never throw', () => {
  an(new Uint8Array(0), 'e', 0); an(B(0), 'x'); an(B(0x4d, 0x5a), 'tiny.exe');
  for (let i = 0; i < 300; i++) { const n = Math.floor(Math.random() * 600); an(new Uint8Array(crypto.randomBytes(n)), 'r' + i + '.bin'); }
  for (const sig of [PNG, B(0x50, 0x4b, 3, 4), B(0x52, 0x49, 0x46, 0x46), B(0x38, 0x42, 0x50, 0x53), B(0x4d, 0x5a)])
    for (let n = 0; n <= sig.length; n++) an(sig.subarray(0, n), 'trunc.bin');
});

// ---- zip.js: CRC, stored-size, comment handling
const Z = require('../js/zip.js');
const zlib = require('zlib');
function crc(b) { return parseInt(H.hashBytes(new Uint8Array(b), ['crc32']).crc32, 16) >>> 0; }
function mkZip(name, data, opts) {
  opts = opts || {};
  const nm = Buffer.from(name), raw = Buffer.from(data), comp = opts.deflate ? zlib.deflateRawSync(raw) : raw;
  const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(opts.deflate ? 8 : 0, 8);
  lh.writeUInt32LE(opts.badCrc ? 1 : crc(raw), 14); lh.writeUInt32LE(comp.length, 18); lh.writeUInt32LE(raw.length, 22); lh.writeUInt16LE(nm.length, 26);
  const cd = Buffer.alloc(46); cd.writeUInt32LE(0x02014b50, 0); cd.writeUInt16LE(20, 4); cd.writeUInt16LE(20, 6); cd.writeUInt16LE(opts.deflate ? 8 : 0, 10);
  cd.writeUInt32LE(opts.badCrc ? 1 : crc(raw), 16); cd.writeUInt32LE(comp.length, 20); cd.writeUInt32LE(raw.length, 24); cd.writeUInt16LE(nm.length, 28);
  const local = Buffer.concat([lh, nm, comp]), cdir = Buffer.concat([cd, nm]);
  const eo = Buffer.alloc(22); eo.writeUInt32LE(0x06054b50, 0); eo.writeUInt16LE(1, 8); eo.writeUInt16LE(1, 10); eo.writeUInt32LE(cdir.length, 12); eo.writeUInt32LE(local.length, 16);
  const cm = Buffer.from(opts.comment || ''); eo.writeUInt16LE(cm.length, 20);
  return Buffer.concat([local, cdir, eo, cm]);
}
t('zip: stored and deflate entries extract and verify', async () => {
  for (const deflate of [false, true]) {
    const b = new Blob([mkZip('a.txt', 'hello hello hello', { deflate })]);
    const r = await Z.list(b); assert.strictEqual(r.entries.length, 1);
    assert.strictEqual(Buffer.from(await Z.extract(b, r.entries[0])).toString(), 'hello hello hello');
  }
});
t('zip: archive comment containing an EOCD signature is skipped', async () => {
  const fake = Buffer.concat([Buffer.from([0x50, 0x4b, 5, 6]), Buffer.alloc(26)]);
  const r = await Z.list(new Blob([mkZip('a.txt', 'x', { comment: fake.toString('latin1') })]));
  assert.strictEqual(r.entries[0].name, 'a.txt');
});
t('zip: comment ending in an all-zero EOCD does not hide entries', async () => {
  const fake = Buffer.concat([Buffer.from([0x50, 0x4b, 5, 6]), Buffer.alloc(18)]);
  const z = mkZip('a.txt', 'x', { comment: fake.toString('latin1') });
  const r = await Z.list(new Blob([z]));
  assert.strictEqual(r.entries.length, 1);
  assert.strictEqual(an(cat(z), 'a.zip').id, 'zip');
});
t('zip: legacy CP437 names are decoded', () => {
  assert.strictEqual(Z.decodeName(Uint8Array.from([0x63, 0x61, 0x66, 0x82]), 0), 'caf\u00e9');
});
t('AVIF with generic mif1 brand is AVIF; AAC ADTS is audio', () => {
  const ftyp = (brand, compat) => cat(B(0, 0, 0, 24), ascii('ftyp' + brand), B(0, 0, 0, 0), ascii(compat));
  assert.strictEqual(an(ftyp('mif1', 'avifmif1'), 'a.avif').id, 'avif');
  assert.strictEqual(an(ftyp('mif1', 'mif1heic'), 'a.heic').id, 'heic');
  assert.strictEqual(an(pad(B(0xff, 0xf1, 0x50, 0x80), 64), 'a.aac').id, 'aac');
});
t('zip: CRC mismatch is rejected', async () => {
  const b = new Blob([mkZip('a.txt', 'abcdef', { badCrc: true })]);
  const r = await Z.list(b);
  await assert.rejects(Z.extract(b, r.entries[0]));
});

// ---- detect: heuristics tightened after review
t('SVG must have <svg> as root; a plain-text mention is not SVG', () => {
  assert.strictEqual(an(ascii('<?xml version="1.0"?>\n<!-- c -->\n<svg xmlns="http://www.w3.org/2000/svg"/>'), 'a.svg').id, 'svg');
  assert.notStrictEqual(an(ascii('see <svg> in the spec\n'), 'a.txt').id, 'svg');
});
t('.ai extension alone does not make a file Illustrator', () => {
  assert.notStrictEqual(an(ascii('%PDF-1.5\n1 0 obj'), 'a.ai').id, 'ai');
});

// ---- previews: PSD bounds
t('PSD composite: truncated raw data is rejected, not allocated', async () => {
  const P = require('../js/previews.js');
  const hdr = Buffer.alloc(26); hdr.write('8BPS', 0); hdr.writeUInt16BE(1, 4); hdr.writeUInt16BE(3, 12); hdr.writeUInt32BE(1000, 14); hdr.writeUInt32BE(1000, 18); hdr.writeUInt16BE(8, 22); hdr.writeUInt16BE(3, 24);
  const file = new Blob([Buffer.concat([hdr, Buffer.alloc(12), Buffer.alloc(2), Buffer.alloc(100)])]);
  await assert.rejects(P.psdComposite(file));
});

Promise.all(pending).then(() => { console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0); });