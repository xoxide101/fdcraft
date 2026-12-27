// fdcraft — zip.js
// Read-only ZIP support: central-directory listing and single-entry extraction
// (stored + deflate via the browser's DecompressionStream). Entries are never executed.
(function (global) {
  'use strict';

  var MAX_ENTRIES = 20000;
  var MAX_ENTRY_BYTES = 256 * 1024 * 1024;
  var MAX_RATIO = 1000; // refuse extraction beyond this expansion ratio

  function u16(b, o) { return b[o] | (b[o + 1] << 8); }
  function u32(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }

  // A comment can embed a fake EOCD; accept a candidate only if its directory is located and signed.
  function validEocd(t, i, size) {
    var cdSize = u32(t, i + 12), cdOff = u32(t, i + 16), count = u16(t, i + 10);
    if (count === 0xffff || cdOff === 0xffffffff) return true;
    var at = size - t.length + i;
    if (cdOff + cdSize > at) return false;
    if (count === 0) return cdSize === 0 && cdOff === at;
    var rel = cdOff - (size - t.length);
    if (rel >= 0 && rel + 4 <= t.length) return u32(t, rel) === 0x02014b50;
    return true;
  }

  var CP437 = '\u00c7\u00fc\u00e9\u00e2\u00e4\u00e0\u00e5\u00e7\u00ea\u00eb\u00e8\u00ef\u00ee\u00ec\u00c4\u00c5\u00c9\u00e6\u00c6\u00f4\u00f6\u00f2\u00fb\u00f9\u00ff\u00d6\u00dc\u00a2\u00a3\u00a5\u20a7\u0192\u00e1\u00ed\u00f3\u00fa\u00f1\u00d1\u00aa\u00ba\u00bf\u2310\u00ac\u00bd\u00bc\u00a1\u00ab\u00bb\u2591\u2592\u2593\u2502\u2524\u2561\u2562\u2556\u2555\u2563\u2551\u2557\u255d\u255c\u255b\u2510\u2514\u2534\u252c\u251c\u2500\u253c\u255e\u255f\u255a\u2554\u2569\u2566\u2560\u2550\u256c\u2567\u2568\u2564\u2565\u2559\u2558\u2552\u2553\u256b\u256a\u2518\u250c\u2588\u2584\u258c\u2590\u2580\u03b1\u00df\u0393\u03c0\u03a3\u03c3\u00b5\u03c4\u03a6\u0398\u03a9\u03b4\u221e\u03c6\u03b5\u2229\u2261\u00b1\u2265\u2264\u2320\u2321\u00f7\u2248\u00b0\u2219\u00b7\u221a\u207f\u00b2\u25a0\u00a0';
  // Names without the UTF-8 flag are CP437 unless they happen to be valid UTF-8.
  function decodeName(bytes, flags) {
    if (flags & 0x800) return new TextDecoder('utf-8').decode(bytes);
    try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch (e) { /* legacy name */ }
    var s = '';
    for (var k = 0; k < bytes.length; k++) s += bytes[k] < 0x80 ? String.fromCharCode(bytes[k]) : CP437.charAt(bytes[k] - 0x80);
    return s;
  }

  function list(blob) {
    var tailLen = Math.min(blob.size, 65557 + 22);
    return blob.slice(blob.size - tailLen).arrayBuffer().then(function (tb) {
      var t = new Uint8Array(tb), eocd = -1, i;
      for (i = t.length - 22; i >= 0; i--) {
        if (t[i] === 0x50 && t[i + 1] === 0x4b && t[i + 2] === 5 && t[i + 3] === 6 && i + 22 + u16(t, i + 20) === t.length && validEocd(t, i, blob.size)) { eocd = i; break; }
      }
      if (eocd < 0) throw new Error('No ZIP end-of-central-directory record found (truncated or not a ZIP).');
      var count = u16(t, eocd + 10), cdSize = u32(t, eocd + 12), cdOff = u32(t, eocd + 16);
      if (count === 0xffff || cdOff === 0xffffffff) throw new Error('ZIP64 archives are not supported yet.');
      if (cdOff + cdSize > blob.size) throw new Error('Central directory points outside the file (corrupt ZIP).');
      if (cdSize > 64 * 1024 * 1024) throw new Error('Central directory is unreasonably large.');
      return blob.slice(cdOff, cdOff + cdSize).arrayBuffer().then(function (cb) {
        var b = new Uint8Array(cb), p = 0, entries = [];
        for (var n = 0; n < count && n < MAX_ENTRIES; n++) {
          if (p + 46 > b.length || u32(b, p) !== 0x02014b50) break;
          var flags = u16(b, p + 8), nLen = u16(b, p + 28), eLen = u16(b, p + 30), cLen = u16(b, p + 32);
          if (p + 46 + nLen > b.length) break;
          entries.push({
            name: decodeName(b.subarray(p + 46, p + 46 + nLen), flags),
            method: u16(b, p + 10), flags: flags, encrypted: (flags & 1) !== 0,
            crc: u32(b, p + 16), csize: u32(b, p + 20), size: u32(b, p + 24), offset: u32(b, p + 42),
            dir: b[p + 46 + nLen - 1] === 0x2f
          });
          p += 46 + nLen + eLen + cLen;
        }
        return { entries: entries, truncated: count > MAX_ENTRIES };
      });
    });
  }

  function extract(blob, entry) {
    if (entry.encrypted) return Promise.reject(new Error('Entry is encrypted.'));
    if (entry.size > MAX_ENTRY_BYTES) return Promise.reject(new Error('Entry too large to extract in the browser.'));
    if (entry.csize > 0 && entry.size / entry.csize > MAX_RATIO && entry.size > 1024 * 1024) return Promise.reject(new Error('Refusing: suspicious compression ratio (possible zip bomb).'));
    return blob.slice(entry.offset, entry.offset + 30).arrayBuffer().then(function (hb) {
      var h = new Uint8Array(hb);
      if (u32(h, 0) !== 0x04034b50) throw new Error('Bad local header.');
      var start = entry.offset + 30 + u16(h, 26) + u16(h, 28);
      var data = blob.slice(start, start + entry.csize);
      if (entry.method === 0 && entry.csize !== entry.size) throw new Error('Stored entry sizes disagree (corrupt ZIP).');
      if (entry.method === 0) return data.arrayBuffer().then(function (x) { return checked(new Uint8Array(x), entry); });
      if (entry.method !== 8) throw new Error('Unsupported compression method ' + entry.method + '.');
      if (typeof DecompressionStream === 'undefined') throw new Error('This browser lacks DecompressionStream.');
      var ds = data.stream().pipeThrough(new DecompressionStream('deflate-raw'));
      return readLimited(ds, entry.size).then(function (out) { return checked(out, entry); });
    });
  }

  function checked(out, entry) {
    if (out.length !== entry.size) throw new Error('Entry length does not match the central directory (corrupt ZIP).');
    if (!global.FDHash) throw new Error('Hash module missing; cannot verify entry.');
    if (parseInt(global.FDHash.hashBytes(out, ['crc32']).crc32, 16) !== entry.crc) throw new Error('CRC mismatch: entry is corrupt.');
    return out;
  }

  function readLimited(stream, limit) {
    var reader = stream.getReader(), chunks = [], total = 0;
    function pump() {
      return reader.read().then(function (r) {
        if (r.done) {
          var out = new Uint8Array(total), o = 0;
          chunks.forEach(function (c) { out.set(c, o); o += c.length; });
          return out;
        }
        total += r.value.length;
        if (total > limit) { reader.cancel(); throw new Error('Decompressed data exceeds declared size.'); }
        chunks.push(r.value);
        return pump();
      });
    }
    return pump();
  }

  var api = { list: list, extract: extract, decodeName: decodeName };
  global.FDZip = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
