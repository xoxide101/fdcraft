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

  function list(blob) {
    var tailLen = Math.min(blob.size, 65557 + 22);
    return blob.slice(blob.size - tailLen).arrayBuffer().then(function (tb) {
      var t = new Uint8Array(tb), eocd = -1, i;
      for (i = t.length - 22; i >= 0; i--) {
        if (t[i] === 0x50 && t[i + 1] === 0x4b && t[i + 2] === 5 && t[i + 3] === 6 && i + 22 + u16(t, i + 20) === t.length) { eocd = i; break; }
      }
      if (eocd < 0) throw new Error('No ZIP end-of-central-directory record found (truncated or not a ZIP).');
      var count = u16(t, eocd + 10), cdSize = u32(t, eocd + 12), cdOff = u32(t, eocd + 16);
      if (count === 0xffff || cdOff === 0xffffffff) throw new Error('ZIP64 archives are not supported yet.');
      if (cdOff + cdSize > blob.size) throw new Error('Central directory points outside the file (corrupt ZIP).');
      if (cdSize > 64 * 1024 * 1024) throw new Error('Central directory is unreasonably large.');
      return blob.slice(cdOff, cdOff + cdSize).arrayBuffer().then(function (cb) {
        var b = new Uint8Array(cb), p = 0, entries = [], dec = new TextDecoder('utf-8');
        for (var n = 0; n < count && n < MAX_ENTRIES; n++) {
          if (p + 46 > b.length || u32(b, p) !== 0x02014b50) break;
          var flags = u16(b, p + 8), nLen = u16(b, p + 28), eLen = u16(b, p + 30), cLen = u16(b, p + 32);
          if (p + 46 + nLen > b.length) break;
          entries.push({
            name: dec.decode(b.subarray(p + 46, p + 46 + nLen)),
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

  var api = { list: list, extract: extract };
  global.FDZip = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
