// fdcraft — hash.js
// Incremental MD5 / SHA-1 / SHA-256 / CRC32 in plain JS so huge files can be
// hashed in chunks without loading them into memory. Nothing leaves the browser.
(function (global) {
  'use strict';

  function rotl(x, n) { return (x << n) | (x >>> (32 - n)); }
  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
  function hex(words, littleEndian) {
    var s = '';
    for (var i = 0; i < words.length; i++) {
      for (var j = 0; j < 4; j++) {
        var sh = littleEndian ? j * 8 : 24 - j * 8;
        s += ('0' + ((words[i] >>> sh) & 255).toString(16)).slice(-2);
      }
    }
    return s;
  }

  // Generic 64-byte-block Merkle–Damgård wrapper.
  function BlockHash(init, compress, littleEndian) {
    this.h = init.slice();
    this.compress = compress;
    this.le = littleEndian;
    this.buf = new Uint8Array(64);
    this.bufLen = 0;
    this.total = 0;
    this.w = new Int32Array(80);
  }
  BlockHash.prototype.update = function (data) {
    var i = 0, n = data.length;
    this.total += n;
    if (this.bufLen) {
      while (i < n && this.bufLen < 64) this.buf[this.bufLen++] = data[i++];
      if (this.bufLen === 64) { this.compress(this.h, this.buf, 0, this.w); this.bufLen = 0; }
    }
    while (i + 64 <= n) { this.compress(this.h, data, i, this.w); i += 64; }
    while (i < n) this.buf[this.bufLen++] = data[i++];
    return this;
  };
  BlockHash.prototype.digest = function () {
    var bits = this.total * 8, lo = bits >>> 0, hi = Math.floor(bits / 4294967296) >>> 0;
    var pad = new Uint8Array(((this.bufLen < 56) ? 64 : 128) - this.bufLen);
    pad[0] = 0x80;
    var L = pad.length;
    if (this.le) {
      for (var i = 0; i < 4; i++) { pad[L - 8 + i] = (lo >>> (8 * i)) & 255; pad[L - 4 + i] = (hi >>> (8 * i)) & 255; }
    } else {
      for (var j = 0; j < 4; j++) { pad[L - 4 + j] = (lo >>> (24 - 8 * j)) & 255; pad[L - 8 + j] = (hi >>> (24 - 8 * j)) & 255; }
    }
    var total = this.total;
    this.update(pad);
    this.total = total;
    return hex(this.h, this.le);
  };

  function sha1Compress(h, b, o, w) {
    var i, t;
    for (i = 0; i < 16; i++) w[i] = (b[o + 4 * i] << 24) | (b[o + 4 * i + 1] << 16) | (b[o + 4 * i + 2] << 8) | b[o + 4 * i + 3];
    for (i = 16; i < 80; i++) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    var a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
    for (i = 0; i < 80; i++) {
      var f, k;
      if (i < 20) { f = (bb & c) | (~bb & d); k = 0x5a827999; }
      else if (i < 40) { f = bb ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (bb & c) | (bb & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = bb ^ c ^ d; k = 0xca62c1d6; }
      t = (rotl(a, 5) + f + e + k + w[i]) | 0;
      e = d; d = c; c = rotl(bb, 30); bb = a; a = t;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + bb) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0; h[4] = (h[4] + e) | 0;
  }

  var K256 = new Int32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);

  function sha256Compress(h, b, o, w) {
    var i;
    for (i = 0; i < 16; i++) w[i] = (b[o + 4 * i] << 24) | (b[o + 4 * i + 1] << 16) | (b[o + 4 * i + 2] << 8) | b[o + 4 * i + 3];
    for (i = 16; i < 64; i++) {
      var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    var a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (i = 0; i < 64; i++) {
      var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      var ch = (e & f) ^ (~e & g);
      var t1 = (hh + S1 + ch + K256[i] + w[i]) | 0;
      var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      var maj = (a & bb) ^ (a & c) ^ (bb & c);
      var t2 = (S0 + maj) | 0;
      hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = bb; bb = a; a = (t1 + t2) | 0;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + bb) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
    h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
  }

  var MD5_S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  var MD5_K = new Int32Array(64);
  for (var mi = 0; mi < 64; mi++) MD5_K[mi] = Math.floor(Math.abs(Math.sin(mi + 1)) * 4294967296) | 0;

  function md5Compress(h, b, o, w) {
    var i;
    for (i = 0; i < 16; i++) w[i] = b[o + 4 * i] | (b[o + 4 * i + 1] << 8) | (b[o + 4 * i + 2] << 16) | (b[o + 4 * i + 3] << 24);
    var a = h[0], bb = h[1], c = h[2], d = h[3];
    for (i = 0; i < 64; i++) {
      var f, g;
      if (i < 16) { f = (bb & c) | (~bb & d); g = i; }
      else if (i < 32) { f = (d & bb) | (~d & c); g = (5 * i + 1) % 16; }
      else if (i < 48) { f = bb ^ c ^ d; g = (3 * i + 5) % 16; }
      else { f = c ^ (bb | ~d); g = (7 * i) % 16; }
      var tmp = d; d = c; c = bb;
      bb = (bb + rotl((a + f + MD5_K[i] + w[g]) | 0, MD5_S[(i >> 4) * 4 + (i & 3)])) | 0;
      a = tmp;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + bb) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
  }

  var CRC_T = new Int32Array(256);
  for (var n = 0; n < 256; n++) { var c = n; for (var k = 0; k < 8; k++) c = c & 1 ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1); CRC_T[n] = c; }
  function Crc32() { this.c = -1; }
  Crc32.prototype.update = function (d) { var c = this.c; for (var i = 0; i < d.length; i++) c = CRC_T[(c ^ d[i]) & 255] ^ (c >>> 8); this.c = c; return this; };
  Crc32.prototype.digest = function () { return ('00000000' + ((this.c ^ -1) >>> 0).toString(16)).slice(-8); };

  var ALGOS = {
    md5: function () { return new BlockHash([0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476], md5Compress, true); },
    sha1: function () { return new BlockHash([0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476, 0xc3d2e1f0 | 0], sha1Compress, false); },
    sha256: function () { return new BlockHash([0x6a09e667, 0xbb67ae85 | 0, 0x3c6ef372, 0xa54ff53a | 0, 0x510e527f, 0x9b05688c | 0, 0x1f83d9ab, 0x5be0cd19], sha256Compress, false); },
    crc32: function () { return new Crc32(); }
  };

  // Hash bytes (Uint8Array) in one call. Handy for tests and small buffers.
  function hashBytes(bytes, algos) {
    var out = {}, hs = (algos || Object.keys(ALGOS)).map(function (a) { return [a, ALGOS[a]()]; });
    hs.forEach(function (p) { p[1].update(bytes); out[p[0]] = p[1].digest(); });
    return out;
  }

  // Stream a File/Blob in chunks, reporting progress; yields to the UI between chunks.
  function hashBlob(blob, opts) {
    opts = opts || {};
    var CH = 4 * 1024 * 1024, hs = Object.keys(ALGOS).map(function (a) { return [a, ALGOS[a]()]; });
    var pos = 0;
    function next() {
      if (opts.cancelled && opts.cancelled()) return Promise.reject(new Error('cancelled'));
      if (pos >= blob.size) {
        var out = {}; hs.forEach(function (p) { out[p[0]] = p[1].digest(); }); return Promise.resolve(out);
      }
      return blob.slice(pos, pos + CH).arrayBuffer().then(function (buf) {
        var u = new Uint8Array(buf);
        hs.forEach(function (p) { p[1].update(u); });
        pos += CH;
        if (opts.onProgress) opts.onProgress(Math.min(1, pos / Math.max(1, blob.size)));
        return new Promise(function (r) { setTimeout(r, 0); }).then(next);
      });
    }
    return next();
  }

  var api = { hashBytes: hashBytes, hashBlob: hashBlob, ALGOS: Object.keys(ALGOS) };
  global.FDHash = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
