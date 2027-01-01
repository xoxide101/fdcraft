// fdcraft — previews.js
// Honest preview extraction for design/proprietary formats:
//  - PSD/PSB: decodes the flattened composite image stored in the file
//  - ZIP-based packages (CDR X4+, Sketch, XD, IDML, Office, ODF): embedded thumbnail
//  - RIFF CorelDRAW (<= X3): embedded DISP bitmap (best effort)
//  - XMP base64 thumbnails (AI, PSD, INDD, EPS, PDF, TIFF…)
//  - Camera RAW / anything else: largest decodable embedded JPEG
// Nothing here renders the real vector drawing; callers label results accordingly.
(function (global) {
  'use strict';

  var MAX_PIXELS = 100e6;
  var SCAN_BYTES = 16 * 1024 * 1024;

  function u16(b, o) { return (b[o] << 8) | b[o + 1]; }
  function u32(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }
  function le32(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }
  function ascii(b, o, n) { var s = ''; for (var i = o; i < o + n && i < b.length; i++) s += String.fromCharCode(b[i]); return s; }

  function blobURL(bytes, mime) { return URL.createObjectURL(new Blob([bytes], { type: mime })); }

  function sniffImageMime(b) {
    if (b[0] === 0x89 && b[1] === 0x50) return 'image/png';
    if (b[0] === 0xff && b[1] === 0xd8) return 'image/jpeg';
    if (b[0] === 0x42 && b[1] === 0x4d) return 'image/bmp';
    if (b[0] === 0x47 && b[1] === 0x49) return 'image/gif';
    if (b[0] === 0x52 && b[1] === 0x49) return 'image/webp';
    return null;
  }

  // ---------- PSD ----------
  function readPSDMeta(head) {
    if (ascii(head, 0, 4) !== '8BPS') throw new Error('Not a PSD file.');
    var version = u16(head, 4);
    return { version: version, channels: u16(head, 12), height: u32(head, 14), width: u32(head, 18), depth: u16(head, 22), mode: u16(head, 24) };
  }

  function readSlice(blob, start, len) {
    return blob.slice(start, start + len).arrayBuffer().then(function (b) {
      if (b.byteLength !== len) throw new Error('PSD is truncated.');
      return new Uint8Array(b);
    });
  }

  // PackBits row: must consume exactly [p, end) and produce exactly w pixels.
  function unpackRow(d, p, end, plane, o, w) {
    var x = 0, hd, n, v, k;
    while (p < end && x < w) {
      hd = d[p++];
      if (hd < 128) {
        n = hd + 1;
        if (p + n > end || x + n > w) throw new Error('PSD RLE data is corrupt.');
        for (k = 0; k < n; k++) plane[o + x++] = d[p++];
      } else if (hd > 128) {
        n = 257 - hd;
        if (p >= end || x + n > w) throw new Error('PSD RLE data is corrupt.');
        v = d[p++];
        for (k = 0; k < n; k++) plane[o + x++] = v;
      }
    }
    if (x !== w) throw new Error('PSD RLE row is shorter than the image width.');
  }

  function psdComposite(blob) {
    var meta, big;
    return blob.slice(0, 26).arrayBuffer().then(function (hb) {
      meta = readPSDMeta(new Uint8Array(hb));
      big = meta.version === 2;
      if (!meta.width || !meta.height || meta.channels < 1 || meta.channels > 56) throw new Error('PSD header has invalid dimensions or channel count.');
      if (meta.width * meta.height > MAX_PIXELS) throw new Error('Image is larger than ' + MAX_PIXELS / 1e6 + ' megapixels; refusing to decode.');
      if (meta.depth !== 8) throw new Error('Only 8-bit PSD composites are decoded (this file is ' + meta.depth + '-bit).');
      if (meta.mode !== 3 && meta.mode !== 1) throw new Error('Colour mode ' + meta.mode + ' (e.g. CMYK/Lab/indexed) is not decoded yet.');
      return blob.slice(26, 26 + 4).arrayBuffer();
    }).then(function (cb) {
      var pos = 26, cmLen = u32(new Uint8Array(cb), 0);
      pos += 4 + cmLen;
      return blob.slice(pos, pos + 4).arrayBuffer().then(function (rb) {
        var irLen = u32(new Uint8Array(rb), 0);
        pos += 4 + irLen;
        var lw = big ? 8 : 4;
        return blob.slice(pos, pos + lw).arrayBuffer().then(function (lb) {
          var l = new Uint8Array(lb), lmLen = big ? u32(l, 4) : u32(l, 0);
          var secStart = pos + lw, end = secStart + lmLen;
          pos = end;
          // A negative layer count means the first extra channel is the merged-image transparency.
          var peek = lmLen >= lw + 2 ? readSlice(blob, secStart, lw + 2) : Promise.resolve(null);
          return peek.then(function (pk) {
            var mergedAlpha = !!pk && (big ? u32(pk, 4) : u32(pk, 0)) >= 2 && (pk[lw] & 0x80) !== 0;
            return readSlice(blob, end, 2).then(function (cb2) { meta.mergedAlpha = mergedAlpha; return { pos: end, comp: u16(cb2, 0) }; });
          });
        });
      });
    }).then(function (st) {
      var w = meta.width, h = meta.height, ch = meta.mode === 1 ? Math.min(meta.channels, 2) : Math.min(meta.channels, 4);
      var need = meta.mode === 1 ? 1 : 3;
      if (meta.channels < need) throw new Error('PSD declares too few channels for its colour mode.');
      var p = st.pos + 2, size = blob.size;
      if (st.comp === 0) {
        var rawLen = ch * w * h;
        if (p + rawLen > size) throw new Error('PSD is truncated: composite image data is incomplete.');
        return readSlice(blob, p, rawLen).then(function (d) {
          var planes = [];
          for (var c = 0; c < ch; c++) planes.push(d.subarray(c * w * h, (c + 1) * w * h));
          return planes;
        });
      }
      if (st.comp !== 1) throw new Error('Composite uses compression ' + st.comp + ' (ZIP) which is not decoded yet.');
      var cw = big ? 4 : 2, rows = ch * h, tableAll = meta.channels * h * cw, maxRow = 2 * w + 2; // PackBits worst case: one-byte literal packets (2 bytes per pixel)
      if (p + tableAll > size) throw new Error('PSD is truncated: RLE row table is incomplete.');
      return readSlice(blob, p, rows * cw).then(function (tb) {
        var counts = new Array(rows), total = 0, i;
        for (i = 0; i < rows; i++) {
          counts[i] = big ? u32(tb, i * 4) : u16(tb, i * 2);
          if (counts[i] > maxRow) throw new Error('PSD has an invalid RLE row length.');
          total += counts[i];
        }
        var dataStart = p + tableAll;
        if (dataStart + total > size) throw new Error('PSD is truncated: RLE image data is incomplete.');
        return readSlice(blob, dataStart, total).then(function (d) {
          var planes = [], q = 0, c, y;
          for (c = 0; c < ch; c++) {
            var plane = new Uint8Array(w * h);
            for (y = 0; y < h; y++) { var n = counts[c * h + y]; unpackRow(d, q, q + n, plane, y * w, w); q += n; }
            planes.push(plane);
          }
          return planes;
        });
      });
    }).then(function (planes) {
      var w = meta.width, h = meta.height, alphaOK = meta.mergedAlpha;
      var cv = document.createElement('canvas'); cv.width = w; cv.height = h;
      var ctx = cv.getContext('2d'), img = ctx.createImageData(w, h), px = img.data, n2 = w * h, j;
      for (j = 0; j < n2; j++) {
        if (meta.mode === 1) { px[j * 4] = px[j * 4 + 1] = px[j * 4 + 2] = planes[0][j]; px[j * 4 + 3] = planes.length > 1 && alphaOK ? planes[1][j] : 255; }
        else { px[j * 4] = planes[0][j]; px[j * 4 + 1] = planes[1][j]; px[j * 4 + 2] = planes[2][j]; px[j * 4 + 3] = planes.length > 3 && alphaOK ? planes[3][j] : 255; }
      }
      ctx.putImageData(img, 0, 0);
      return { canvas: cv, width: w, height: h, label: 'Flattened composite stored in the file (' + w + '×' + h + '). Layers, text and effects are not re-rendered.', tier: 'Exact composite' };
    });
  }

  // ---------- ZIP-based thumbnails ----------
  var THUMB_RE = /(^|\/)(thumbnail|preview|thumb)[^\/]*\.(png|jpe?g|bmp|gif)$|(^|\/)(thumbnails|previews)\/[^\/]+\.(png|jpe?g|bmp)$/i;
  function zipThumbnail(blob) {
    return global.FDZip.list(blob).then(function (r) {
      var cands = r.entries.filter(function (e) { return !e.dir && THUMB_RE.test(e.name); });
      if (!cands.length) throw new Error('No thumbnail/preview image found inside this package.');
      cands.sort(function (a, b) { return b.size - a.size; });
      var e = cands[0];
      return global.FDZip.extract(blob, e).then(function (bytes) {
        var mime = sniffImageMime(bytes);
        if (!mime) throw new Error('Embedded thumbnail "' + e.name + '" is not a recognised image.');
        return { url: blobURL(bytes, mime), label: 'Thumbnail stored inside the file ("' + e.name + '"). It is a small preview, not the full drawing.', tier: 'Embedded preview' };
      });
    });
  }

  // ---------- RIFF CorelDRAW DISP ----------
  function riffDisp(blob) {
    return blob.slice(0, Math.min(blob.size, SCAN_BYTES)).arrayBuffer().then(function (buf) {
      var b = new Uint8Array(buf), p = 12, found = null, guard = 0;
      while (p + 8 <= b.length && guard++ < 10000 && !found) {
        var id = ascii(b, p, 4), sz = le32(b, p + 4);
        if (id === 'DISP') { found = b.subarray(p + 8, Math.min(b.length, p + 8 + sz)); break; }
        if (id === 'LIST' || id === 'RIFF') { p += 12; continue; }
        p += 8 + sz + (sz & 1);
      }
      if (!found) throw new Error('No DISP preview chunk found in this CorelDRAW file.');
      var k;
      for (k = 0; k <= Math.min(16, found.length - 14); k++) {
        if (found[k] === 0x42 && found[k + 1] === 0x4d) return { url: blobURL(found.subarray(k), 'image/bmp'), label: 'Bitmap preview stored in the CorelDRAW file (DISP chunk). Not the full drawing.', tier: 'Embedded preview' };
      }
      for (k = 0; k <= Math.min(16, found.length - 40); k++) {
        if (le32(found, k) === 40) {
          var bpp = found[k + 14] | (found[k + 15] << 8), clr = le32(found, k + 32) || (bpp <= 8 ? 1 << bpp : 0);
          var off = 14 + 40 + clr * 4, dib = found.subarray(k), out = new Uint8Array(14 + dib.length);
          out[0] = 0x42; out[1] = 0x4d; out[2] = out.length & 255; out[3] = (out.length >> 8) & 255; out[4] = (out.length >> 16) & 255; out[5] = (out.length >> 24) & 255;
          out[10] = off & 255; out[11] = (off >> 8) & 255; out[12] = (off >> 16) & 255; out[13] = (off >> 24) & 255;
          out.set(dib, 14);
          return { url: blobURL(out, 'image/bmp'), label: 'Bitmap preview stored in the CorelDRAW file (DISP chunk). Not the full drawing.', tier: 'Embedded preview' };
        }
      }
      throw new Error('DISP chunk does not contain a recognisable bitmap.');
    });
  }

  // ---------- XMP base64 thumbnails ----------
  function xmpThumbnail(blob) {
    var parts = [blob.slice(0, Math.min(blob.size, 4 * 1024 * 1024))];
    if (blob.size > 8 * 1024 * 1024) parts.push(blob.slice(blob.size - 2 * 1024 * 1024));
    return Promise.all(parts.map(function (p) { return p.text ? p.text() : new Response(p).text(); })).then(function (texts) {
      var t = texts.join('\n'), m = /<xmpGImg:image>([^<]+)<\/xmpGImg:image>/.exec(t);
      if (!m) throw new Error('No XMP thumbnail found.');
      var b64 = m[1].replace(/&#x[0-9A-Fa-f]+;|&#\d+;|\s/g, '');
      var bin = atob(b64), bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      var mime = sniffImageMime(bytes);
      if (!mime) throw new Error('XMP thumbnail is not a recognised image.');
      return { url: blobURL(bytes, mime), label: 'Thumbnail from the file\'s XMP metadata. Small preview, not the full artwork.', tier: 'Embedded preview' };
    });
  }

  // ---------- largest embedded JPEG (RAW and others) ----------
  function embeddedJpeg(blob) {
    return blob.slice(0, Math.min(blob.size, SCAN_BYTES)).arrayBuffer().then(function (buf) {
      var b = new Uint8Array(buf), starts = [], i;
      for (i = 0; i + 3 < b.length; i++) if (b[i] === 0xff && b[i + 1] === 0xd8 && b[i + 2] === 0xff) starts.push(i);
      if (!starts.length) throw new Error('No embedded JPEG found.');
      // A JPEG can embed its own EXIF thumbnail, so the next SOI is not the end of the current one.
      // Browsers ignore data after EOI, so each candidate runs to the end of the scanned window.
      var spans = starts.filter(function (s) { return b.length - s > 2048; }).slice(0, 12).map(function (s) { return { s: s, e: b.length }; });
      if (!spans.length) throw new Error('Only tiny embedded JPEGs found.');
      // Probe one candidate at a time so only one decoder and one extra copy are alive at once.
      var best = null;
      function probe(n) {
        if (n >= spans.length) return Promise.resolve();
        var sp = spans[n], url = blobURL(b.subarray(sp.s, sp.e), 'image/jpeg');
        return new Promise(function (res) {
          var im = new Image();
          im.onload = function () { res({ url: url, w: im.naturalWidth, h: im.naturalHeight }); };
          im.onerror = function () { URL.revokeObjectURL(url); res(null); };
          im.src = url;
        }).then(function (r) {
          if (r) {
            if (!best || r.w * r.h > best.w * best.h) { if (best) URL.revokeObjectURL(best.url); best = r; }
            else URL.revokeObjectURL(r.url);
          }
          return probe(n + 1);
        });
      }
      return probe(0).then(function () {
        if (!best) throw new Error('Embedded JPEG data did not decode.');
        return { url: best.url, label: 'Largest JPEG preview embedded in the file (' + best.w + '×' + best.h + '). Not a full decode of the original data.', tier: 'Embedded preview' };
      });
    });
  }
  function firstSuccess(fns) {
    var errs = [];
    return fns.reduce(function (p, fn) {
      return p.catch(function (e) { if (e) errs.push(e.message); return fn(); });
    }, Promise.reject(null)).catch(function (e) {
      if (e) errs.push(e.message);
      throw new Error(errs.filter(Boolean).join(' · '));
    });
  }

  // Pick strategies by detected id/category.
  function extract(blob, info) {
    var id = info.id, order;
    if (id === 'psd') order = [psdComposite, xmpThumbnail, embeddedJpeg];
    else if (id === 'cdr') order = [riffDisp, embeddedJpeg];
    else if (/^(cdr-zip|sketch|xd|idml|docx|xlsx|pptx|odf|vsdx|epub|ooxml|apk|zip)$/.test(id)) order = [zipThumbnail, xmpThumbnail];
    else if (id === 'ai-ps' || id === 'eps' || id === 'eps-dos' || id === 'ai') order = [xmpThumbnail, embeddedJpeg];
    else order = [xmpThumbnail, embeddedJpeg];
    return firstSuccess(order.map(function (f) { return function () { return f(blob); }; }));
  }

  global.FDPreviews = { extract: extract, psdComposite: psdComposite, sniffImageMime: sniffImageMime };
  if (typeof module !== 'undefined' && module.exports) module.exports = global.FDPreviews;
})(typeof window !== 'undefined' ? window : globalThis);
