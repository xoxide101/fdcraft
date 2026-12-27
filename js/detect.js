// fdcraft — detect.js
// Type identification: magic bytes + container probes + text sniffing +
// extension-mismatch warnings. Pure functions on bytes; no DOM needed.
(function (global) {
  'use strict';

  var HEAD_BYTES = 65536;
  var S = global.FDSignatures || (typeof require !== 'undefined' ? require('./signatures.js') : null);

  var RAW_EXTS = ['cr2', 'cr3', 'nef', 'arw', 'dng', 'orf', 'rw2', 'raf', 'raw', 'pef', 'srw'];
  var EXEC_EXTS = ['exe', 'scr', 'com', 'bat', 'cmd', 'js', 'vbs', 'ps1', 'msi', 'jar', 'lnk', 'dll', 'pif', 'hta'];
  var DOCISH_EXTS = ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'jpg', 'jpeg', 'png', 'gif', 'zip', 'rtf', 'csv', 'mp3', 'mp4'];

  function hexToBytes(h) {
    var out = new Uint8Array(h.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }
  var SIGS = S.SIGNATURES.map(function (s) {
    return { id: s[0], name: s[1], category: s[2], mime: s[3], exts: s[4], off: s[5], bytes: hexToBytes(s[6]) };
  }).sort(function (a, b) { return b.bytes.length - a.bytes.length; });

  function at(b, off, pat) {
    if (off < 0 || off + pat.length > b.length) return false;
    for (var i = 0; i < pat.length; i++) if (b[off + i] !== pat[i]) return false;
    return true;
  }
  function str(b, off, len) {
    var s = '';
    for (var i = off; i < Math.min(b.length, off + len); i++) s += String.fromCharCode(b[i]);
    return s;
  }
  function latin1(b) {
    var s = '', CH = 8192;
    for (var i = 0; i < b.length; i += CH) s += String.fromCharCode.apply(null, b.subarray(i, i + CH));
    return s;
  }
  function u32le(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }

  function entropy(b) {
    if (!b.length) return 0;
    var c = new Array(256).fill(0), e = 0, i;
    for (i = 0; i < b.length; i++) c[b[i]]++;
    for (i = 0; i < 256; i++) if (c[i]) { var p = c[i] / b.length; e -= p * Math.log2(p); }
    return e;
  }

  function T(id, name, category, mime, exts, reason, confidence) {
    return { id: id, name: name, category: category, mime: mime, exts: exts, reason: reason, confidence: confidence || 'high', sig: true };
  }

  function u16le(b, o) { return b[o] | (b[o + 1] << 8); }

  // Entry names from the central directory (in the file tail) when it is inside the tail window,
  // otherwise by walking local headers from the start of the file.
  function cdInTail(tail, i, size) {
    var cdOff = u32le(tail, i + 16), base = size - tail.length, cnt = u16le(tail, i + 10);
    var at = base + i;
    if (cnt === 0) return u32le(tail, i + 12) === 0 && cdOff === at;
    if (cdOff + u32le(tail, i + 12) > at) return false;
    if (cdOff < base) return true;
    return cdOff - base + 4 <= tail.length && u32le(tail, cdOff - base) === 0x02014b50;
  }

  function zipNames(head, tail, size) {
    var names = [], dec = new TextDecoder('utf-8'), i, p;
    if (tail && tail.length >= 22) {
      for (i = tail.length - 22; i >= 0; i--) {
        if (tail[i] === 0x50 && tail[i + 1] === 0x4b && tail[i + 2] === 5 && tail[i + 3] === 6 && i + 22 + u16le(tail, i + 20) === tail.length && cdInTail(tail, i, size)) break;
      }
      if (i >= 0) {
        var cdOff = u32le(tail, i + 16), base = size - tail.length;
        if (cdOff >= base && cdOff < size) {
          p = cdOff - base;
          while (p + 46 <= tail.length && u32le(tail, p) === 0x02014b50 && names.length < 20000) {
            var nl = u16le(tail, p + 28);
            if (p + 46 + nl > tail.length) break;
            names.push(dec.decode(tail.subarray(p + 46, p + 46 + nl)));
            p += 46 + nl + u16le(tail, p + 30) + u16le(tail, p + 32);
          }
          if (names.length) return names;
        }
      }
    }
    p = 0;
    while (p + 30 <= head.length && u32le(head, p) === 0x04034b50 && names.length < 2000) {
      var n2 = u16le(head, p + 26);
      if (p + 30 + n2 > head.length) break;
      names.push(dec.decode(head.subarray(p + 30, p + 30 + n2)));
      if (u16le(head, p + 6) & 8) break; // sizes live in a data descriptor; cannot skip safely
      p += 30 + n2 + u16le(head, p + 28) + u32le(head, p + 18);
    }
    return names;
  }

  function classifyZip(b, ext, names) {
    var h = '\n' + names.join('\n');
    var mt = /^PK\x03\x04[\s\S]{26}mimetype([\s\S]{0,80})/.exec(latin1(b.subarray(0, 200)));
    if (mt) {
      var m = mt[1];
      if (m.indexOf('application/epub+zip') === 0) return T('epub', 'EPUB e-book', 'document', 'application/epub+zip', ['epub'], 'ZIP with mimetype entry "application/epub+zip"');
      var od = /application\/vnd\.oasis\.opendocument\.(text|spreadsheet|presentation|graphics)/.exec(m);
      if (od) {
        var k = { text: ['odt', 'OpenDocument text'], spreadsheet: ['ods', 'OpenDocument spreadsheet'], presentation: ['odp', 'OpenDocument presentation'], graphics: ['odg', 'OpenDocument drawing'] }[od[1]];
        return T('odf', k[1], 'document', 'application/vnd.oasis.opendocument.' + od[1], [k[0]], 'ZIP with OpenDocument mimetype entry');
      }
    }
    if (h.indexOf('\n[Content_Types].xml') !== -1) {
      if (h.indexOf('\nword/') !== -1) return T('docx', 'Word document (DOCX)', 'document', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', ['docx', 'docm', 'dotx'], 'OOXML package containing word/');
      if (h.indexOf('\nxl/') !== -1) return T('xlsx', 'Excel workbook (XLSX)', 'document', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', ['xlsx', 'xlsm', 'xltx'], 'OOXML package containing xl/');
      if (h.indexOf('\nppt/') !== -1) return T('pptx', 'PowerPoint (PPTX)', 'document', 'application/vnd.openxmlformats-officedocument.presentationml.presentation', ['pptx', 'pptm', 'ppsx'], 'OOXML package containing ppt/');
      if (h.indexOf('\nvisio/') !== -1) return T('vsdx', 'Visio drawing (VSDX)', 'document', 'application/vnd.ms-visio.drawing', ['vsdx'], 'OOXML package containing visio/');
      return T('ooxml', 'OOXML package', 'document', 'application/zip', ['docx', 'xlsx', 'pptx', 'xps'], 'ZIP with [Content_Types].xml', 'medium');
    }
    if (h.indexOf('\ncontent/riffData.cdr') !== -1 || h.indexOf('\nmetadata/thumbnails/') !== -1 && ext === 'cdr') return T('cdr-zip', 'CorelDRAW (X4+ package)', 'design', 'application/vnd.corel-draw', ['cdr', 'cdt'], 'ZIP package with Corel RIFF data / thumbnails');
    if (h.indexOf('\nAndroidManifest.xml') !== -1 || h.indexOf('\nclasses.dex') !== -1) return T('apk', 'Android package (APK)', 'archive', 'application/vnd.android.package-archive', ['apk'], 'ZIP containing AndroidManifest.xml / classes.dex');
    if (h.indexOf('\ndesignmap.xml') !== -1) return T('idml', 'InDesign Markup (IDML)', 'design', 'application/vnd.adobe.indesign-idml-package', ['idml'], 'ZIP containing designmap.xml');
    if (h.indexOf('\nartwork/') !== -1 && h.indexOf('\nmanifest') !== -1) return T('xd', 'Adobe XD', 'design', 'application/vnd.adobe.xd', ['xd'], 'ZIP with artwork/ and manifest');
    if (h.indexOf('\npages/') !== -1 && h.indexOf('\nmeta.json') !== -1) return T('sketch', 'Sketch document', 'design', 'application/x-sketch', ['sketch'], 'ZIP with pages/ and meta.json');
    if (h.indexOf('\nMETA-INF/') !== -1) {
      return ext === 'apk' ? T('apk', 'Android package (APK)', 'archive', 'application/vnd.android.package-archive', ['apk'], 'ZIP with META-INF/')
        : T('jar', 'Java archive (JAR)', 'archive', 'application/java-archive', ['jar', 'war', 'ear'], 'ZIP with META-INF/');
    }
    return T('zip', 'ZIP archive', 'archive', 'application/zip', ['zip'], 'ZIP local file header "PK\\3\\4"');
  }

  function detectRiff(b, ext) {
    var sub = str(b, 8, 4);
    if (sub === 'WEBP') return T('webp', 'WebP image', 'image', 'image/webp', ['webp'], 'RIFF form type "WEBP"');
    if (sub === 'WAVE') return T('wav', 'WAV audio', 'audio', 'audio/wav', ['wav'], 'RIFF form type "WAVE"');
    if (sub === 'AVI ') return T('avi', 'AVI video', 'video', 'video/x-msvideo', ['avi'], 'RIFF form type "AVI "');
    if (/^(CDR|cdr)/.test(sub)) return T('cdr', 'CorelDRAW drawing (RIFF)', 'design', 'application/vnd.corel-draw', ['cdr', 'cdt'], 'RIFF form type "' + sub + '" (Corel)');
    if (/^CMX/.test(sub)) return T('cmx', 'Corel Metafile (CMX)', 'design', 'image/x-cmx', ['cmx'], 'RIFF form type "' + sub + '"');
    return T('riff', 'RIFF container (' + sub.replace(/[^\x20-\x7e]/g, '?') + ')', 'binary', 'application/octet-stream', [], 'RIFF header, unknown form type', 'medium');
  }

  function detectFtyp(b) {
    var brand = str(b, 8, 4);
    var compat = str(b, 16, Math.max(0, Math.min(b.length - 16, 64)));
    if (/^(mif1|msf1)/.test(brand) && /avi[fs]/.test(compat)) return T('avif', 'AVIF image', 'image', 'image/avif', ['avif'], 'ISO-BMFF brand "' + brand + '" with AVIF compatible brand');
    if (/^(heic|heix|hevc|heim|heis|mif1|msf1)/.test(brand)) return T('heic', 'HEIC/HEIF image', 'image', 'image/heic', ['heic', 'heif'], 'ISO-BMFF brand "' + brand + '"');
    if (/^avi[fs]/.test(brand)) return T('avif', 'AVIF image', 'image', 'image/avif', ['avif'], 'ISO-BMFF brand "' + brand + '"');
    if (/^(M4A |M4B )/.test(brand)) return T('m4a', 'M4A audio', 'audio', 'audio/mp4', ['m4a', 'm4b'], 'ISO-BMFF brand "' + brand + '"');
    if (brand === 'qt  ') return T('mov', 'QuickTime movie', 'video', 'video/quicktime', ['mov'], 'ISO-BMFF brand "qt  "');
    if (/^3g/.test(brand)) return T('3gp', '3GPP video', 'video', 'video/3gpp', ['3gp', '3g2'], 'ISO-BMFF brand "' + brand + '"');
    if (brand === 'crx ') return T('cr3', 'Canon RAW (CR3)', 'image', 'image/x-canon-cr3', ['cr3'], 'ISO-BMFF brand "crx "');
    return T('mp4', 'MP4 video', 'video', 'video/mp4', ['mp4', 'm4v'], 'ISO-BMFF brand "' + brand.replace(/[^\x20-\x7e]/g, '?') + '"');
  }

  function detectPE(b) {
    var lfanew = u32le(b, 0x3c);
    if (lfanew > 0 && lfanew + 4 <= b.length && at(b, lfanew, [0x50, 0x45, 0, 0])) {
      var chars = b[lfanew + 22] | (b[lfanew + 23] << 8);
      var machine = b[lfanew + 4] | (b[lfanew + 5] << 8);
      var arch = { 0x14c: 'x86', 0x8664: 'x64', 0xaa64: 'ARM64', 0x1c4: 'ARM' }[machine] || ('0x' + machine.toString(16));
      var isDll = (chars & 0x2000) !== 0;
      return T('pe', (isDll ? 'Windows DLL' : 'Windows executable') + ' (PE, ' + arch + ')', 'executable', 'application/vnd.microsoft.portable-executable', isDll ? ['dll', 'ocx', 'sys'] : ['exe', 'scr', 'sys', 'com'], 'MZ header with valid PE signature');
    }
    return T('mz', 'DOS/Windows executable (MZ)', 'executable', 'application/x-dosexec', ['exe', 'com', 'dll', 'sys', 'scr'], 'MZ header', 'medium');
  }

  function textKind(b, size, ext) {
    var n = Math.min(b.length, 8192), i;
    var bom = null, start = 0;
    if (at(b, 0, [0xef, 0xbb, 0xbf])) { bom = 'utf-8'; start = 3; }
    else if (at(b, 0, [0xff, 0xfe])) bom = 'utf-16le';
    else if (at(b, 0, [0xfe, 0xff])) bom = 'utf-16be';
    if (bom && bom !== 'utf-8') return { text: true, encoding: bom };
    var sus = 0;
    for (i = start; i < n; i++) {
      var c = b[i];
      if (c === 0) return { text: false };
      if (c < 9 || (c > 13 && c < 27) || (c > 27 && c < 32)) sus++;
    }
    if (n - start > 0 && sus / (n - start) > 0.02) return { text: false };
    return { text: true, encoding: 'utf-8' };
  }

  var TEXTUAL = ['text', 'code', 'data'];

  function sniffText(b, size, ext, enc) {
    var s = '';
    enc = enc || 'utf-8';
    try { s = new TextDecoder(enc).decode(b.subarray(0, enc === 'utf-8' ? 4096 : 8192)); } catch (e) { s = latin1(b.subarray(0, 4096)); }
    s = s.replace(/^\ufeff/, '');
    var t = s.replace(/^\s+/, '');
    var lower = t.slice(0, 600).toLowerCase();
    if (/^(?:<\?xml[^>]*\?>\s*|<!--[\s\S]*?-->\s*|<!doctype[^>]*>\s*)*<svg[\s>]/i.test(t)) return T('svg', 'SVG image', 'image', 'image/svg+xml', ['svg'], 'XML text containing <svg>', 'high');
    if (/^<!doctype html|^<html/.test(lower)) return T('html', 'HTML document', 'code', 'text/html', ['html', 'htm'], 'Text starting with an HTML doctype/tag');
    if (t.indexOf('<?xml') === 0) return T('xml', 'XML document', 'data', 'application/xml', ['xml', 'xsl', 'xslt', 'xsd', 'gpx', 'kml', 'plist', 'svg'], 'Text starting with <?xml');
    if (t.indexOf('%!PS-Adobe') === 0) {
      var ai = /%%Creator: Adobe Illustrator/i.test(s);
      return T(ai ? 'ai-ps' : 'eps', ai ? 'Adobe Illustrator (PostScript, legacy)' : 'PostScript / EPS', 'design', 'application/postscript', ai ? ['ai'] : ['eps', 'ps'], 'Text starting with %!PS-Adobe');
    }
    if (/^-----BEGIN [A-Z ]+-----/.test(t)) return T('pem', 'PEM certificate/key', 'text', 'application/x-pem-file', ['pem', 'crt', 'cer', 'key'], 'PEM armor header');
    if (t.indexOf('BEGIN:VCALENDAR') === 0) return T('ics', 'iCalendar', 'data', 'text/calendar', ['ics'], 'Text starting with BEGIN:VCALENDAR');
    if (t.indexOf('BEGIN:VCARD') === 0) return T('vcf', 'vCard', 'data', 'text/vcard', ['vcf'], 'Text starting with BEGIN:VCARD');
    if (t.indexOf('#!') === 0) return T('script', 'Script (shebang)', 'code', 'text/x-script', ['sh', 'py', 'pl', 'rb'], 'Text starting with #!');
    if ((t[0] === '{' || t[0] === '[') && size <= b.length) {
      try { JSON.parse(new TextDecoder(enc).decode(b)); return T('json', 'JSON', 'data', 'application/json', ['json', 'geojson'], 'Parses as JSON'); } catch (e) { /* fall through */ }
    }
    var hint = S.EXT_HINTS[ext];
    if (hint && TEXTUAL.indexOf(hint[1]) !== -1) {
      var h = T('text-' + ext, hint[0], hint[1], 'text/plain', [ext], 'Content is text; type from extension ".' + ext + '"', 'medium');
      h.sig = false; return h;
    }
    var p = T('text', 'Plain text', 'text', 'text/plain', ['txt', 'text', 'log', 'md'], 'Content looks like text (no binary bytes)', 'medium');
    p.sig = false; return p;
  }

  function validSig(id, b) {
    var nt = ((b[4] << 8) | b[5]);
    if (id === 'aiff') return str(b, 8, 4) === 'AIFF' || str(b, 8, 4) === 'AIFC';
    if (id === 'ttf' || id === 'ttf2' || id === 'otf') return b.length >= 12 && nt > 0 && nt <= 512;
    if (id === 'ttc') return b.length >= 12 && (u32be(b, 4) === 0x10000 || u32be(b, 4) === 0x20000);
    return true;
  }
  function u32be(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }

  function detectType(b, ext, size, tail) {
    var i, s;
    if (!b.length) { var e = T('empty', 'Empty file', 'unknown', 'application/x-empty', [], 'Zero bytes', 'high'); e.sig = false; return e; }

    // Container / structured probes first (they need more than a fixed prefix).
    if (at(b, 0, [0x52, 0x49, 0x46, 0x46]) && b.length >= 12) return detectRiff(b, ext);
    if (b.length >= 12 && at(b, 4, [0x66, 0x74, 0x79, 0x70])) return detectFtyp(b);
    if (at(b, 0, [0x50, 0x4b, 3, 4]) || at(b, 0, [0x50, 0x4b, 5, 6])) { var zn = zipNames(b, tail, size), zt = classifyZip(b, ext, zn); zt.zipNames = zn; return zt; }
    if (at(b, 0, [0x4d, 0x5a]) && b.length > 0x40) return detectPE(b);
    if (at(b, 0, [0x42, 0x4d]) && b.length > 18 && [12, 40, 52, 56, 64, 108, 124].indexOf(u32le(b, 14)) !== -1) return T('bmp', 'BMP image', 'image', 'image/bmp', ['bmp', 'dib'], 'BM header with valid DIB header size');
    if (at(b, 0, [0, 0, 1, 0]) && b.length > 6 && (b[4] | (b[5] << 8)) > 0 && (b[4] | (b[5] << 8)) < 256) return T('ico', 'Windows icon (ICO)', 'image', 'image/x-icon', ['ico'], 'ICO header with image count');
    if (at(b, 0, [0, 0, 2, 0]) && b.length > 6 && (b[4] | (b[5] << 8)) > 0 && (b[4] | (b[5] << 8)) < 256) return T('cur', 'Windows cursor (CUR)', 'image', 'image/x-icon', ['cur'], 'CUR header with image count');
    if (at(b, 0, [0x49, 0x49, 0x2a, 0]) || at(b, 0, [0x4d, 0x4d, 0, 0x2a]) || at(b, 0, [0x49, 0x49, 0x55, 0]) || at(b, 0, [0x49, 0x49, 0x52, 0x4f])) {
      if (RAW_EXTS.indexOf(ext) !== -1) {
        var rh = S.EXT_HINTS[ext];
        return T('raw-' + ext, (rh ? rh[0] : 'Camera RAW') + ' (TIFF-based)', 'image', 'image/x-raw', [ext], 'TIFF header + RAW extension ".' + ext + '" (RAW formats share TIFF structure)', 'medium');
      }
      return T('tiff', 'TIFF image', 'image', 'image/tiff', ['tif', 'tiff'], 'TIFF byte-order header');
    }
    if (at(b, 0, [0xca, 0xfe, 0xba, 0xbe])) {
      return b[6] === 0 && b[7] >= 45 ? T('class', 'Java class file', 'executable', 'application/java-vm', ['class'], 'CAFEBABE with Java version ' + b[7])
        : T('macho-fat', 'Mach-O universal binary', 'executable', 'application/x-mach-binary', ['dylib', 'o'], 'CAFEBABE with fat header');
    }
    if (at(b, 0, [0x25, 0x50, 0x44, 0x46])) {
      var head = latin1(b);
      if (/Adobe Illustrator|AIPrivateData|AIMetaData/.test(head)) return T('ai', 'Adobe Illustrator (PDF-compatible)', 'design', 'application/illustrator', ['ai', 'pdf'], 'PDF stream with Illustrator markers');
      return T('pdf', 'PDF document', 'document', 'application/pdf', ['pdf'], 'PDF header "%PDF-"');
    }
    if (at(b, 0, [0x38, 0x42, 0x50, 0x53])) {
      var v = (b[4] << 8) | b[5];
      if (v === 1 || v === 2) return T('psd', v === 2 ? 'Adobe Photoshop (PSB, large document)' : 'Adobe Photoshop (PSD)', 'design', 'image/vnd.adobe.photoshop', ['psd', 'psb'], '"8BPS" header, version ' + v);
    }
    // Generic table, longest pattern first.
    for (i = 0; i < SIGS.length; i++) {
      s = SIGS[i];
      if (at(b, s.off, s.bytes)) {
        if (s.id === 'bz2' && !(b.length > 3 && b[3] >= 0x31 && b[3] <= 0x39)) continue;
        if (!validSig(s.id, b)) continue;
        return T(s.id, s.name, s.category, s.mime, s.exts, 'Magic bytes ' + Array.prototype.map.call(s.bytes.subarray(0, 8), function (x) { return ('0' + x.toString(16)).slice(-2); }).join(' ') + ' at offset ' + s.off);
      }
    }
    if (b[0] === 0xff && (b[1] & 0xf6) === 0xf0 && ((b[2] >> 2) & 15) < 13 && (ext === 'aac' || ext === 'adts')) return T('aac', 'AAC audio (ADTS)', 'audio', 'audio/aac', ['aac'], 'ADTS frame sync + .aac extension', 'medium');
    if (b[0] === 0xff && (b[1] & 0xe0) === 0xe0 && (b[1] & 0x06) !== 0 && (ext === 'mp3' || ext === 'mpga')) return T('mp3', 'MP3 audio', 'audio', 'audio/mpeg', ['mp3'], 'MPEG frame sync + ".mp3" extension', 'medium');

    if (b.length > 262 && str(b, 257, 5) === 'ustar') return T('tar', 'TAR archive', 'archive', 'application/x-tar', ['tar'], '"ustar" at offset 257');
    var tk = textKind(b, size, ext);
    if (!tk.text && b.length > 1024 && str(b, 0, 1024).indexOf('%PDF-') !== -1) return T('pdf', 'PDF document', 'document', 'application/pdf', ['pdf'], 'PDF header within the first 1 KB', 'medium');
    if (tk.text) { var tx = sniffText(b, size, ext, tk.encoding); tx.encoding = tk.encoding; return tx; }

    var hint = S.EXT_HINTS[ext];
    if (hint) { var hh = T('ext-' + ext, hint[0] + ' (unverified)', hint[1], 'application/octet-stream', [ext], 'No matching signature; type guessed from extension only', 'low'); hh.sig = false; return hh; }
    var u = T('unknown', 'Unknown binary data', 'binary', 'application/octet-stream', [], 'No signature matched and content is not text', 'low');
    u.sig = false; return u;
  }

  var BINARY_EXTS = ['jpg', 'jpeg', 'png', 'gif', 'zip', 'docx', 'xlsx', 'pptx', 'mp3', 'mp4', 'pdf', 'doc', 'xls', 'ppt', 'odt', 'ods', 'odp', 'epub', '7z', 'rar', 'gz', 'exe', 'dll', 'psd', 'cdr', 'webp', 'bmp', 'ico', 'tif', 'tiff'];

  function nameWarnings(name, ext, type) {
    var w = [];
    if (/[\u202a-\u202e\u2066-\u2069]/.test(name)) {
      w.push({ level: 'danger', text: 'File name contains hidden right-to-left/bidi control characters — the displayed extension may be disguised.' });
    }
    var m = /\.([A-Za-z0-9]{2,5})\.([A-Za-z0-9]{2,5})$/.exec(name);
    if (m && EXEC_EXTS.indexOf(m[2].toLowerCase()) !== -1 && DOCISH_EXTS.indexOf(m[1].toLowerCase()) !== -1) {
      w.push({ level: 'danger', text: 'Double extension ".' + m[1] + '.' + m[2] + '": looks like a document but is named as ' + m[2].toUpperCase() + '.' });
    }
    if (/[ .]$/.test(name)) w.push({ level: 'warn', text: 'File name ends with a space or dot (used to hide extensions).' });
    return w;
  }

  function mismatchWarnings(type, ext, head) {
    var w = [];
    var known = ext && (S.EXT_HINTS[ext] || BINARY_EXTS.indexOf(ext) !== -1 || SIGS.some(function (s) { return s.exts.indexOf(ext) !== -1; }));
    var textual = type.sig && TEXTUAL.indexOf(type.category) !== -1 && ['pem', 'ics', 'vcf'].indexOf(type.id) === -1;
    if (textual && BINARY_EXTS.indexOf(ext) === -1 && !SIGS.some(function (s) { return s.exts.indexOf(ext) !== -1 && TEXTUAL.indexOf(s.category) === -1; })) {
      /* generic text formats (shebang scripts, XML dialects, JSON) legitimately use many extensions */
    } else if (type.sig && ext && type.exts.length && type.exts.indexOf(ext) === -1) {
      var danger = type.category === 'executable' && (S.EXT_HINTS[ext] || [])[1] !== 'executable';
      w.push({
        level: danger || type.category === 'executable' ? 'danger' : 'warn',
        text: 'Extension ".' + ext + '" does not match content: file is ' + type.name + (type.exts.length ? ' (expected .' + type.exts.slice(0, 4).join(', .') + ')' : '') + '.'
      });
    } else if (!type.sig && known && (type.category === 'text' || type.category === 'binary' || type.confidence === 'low') && ext) {
      var hc = (S.EXT_HINTS[ext] || [])[1];
      var binaryExt = SIGS.some(function (s) { return s.exts.indexOf(ext) !== -1; }) || hc === 'design' || hc === 'executable' || BINARY_EXTS.indexOf(ext) !== -1;
      if (binaryExt && type.id.indexOf('ext-') !== 0 && type.id !== 'text-' + ext) {
        w.push({ level: 'warn', text: 'Extension ".' + ext + '" suggests a binary format but no matching signature was found; the file may be corrupt or mislabeled.' });
      } else if (type.id.indexOf('ext-') === 0 && binaryExt) {
        w.push({ level: 'info', text: 'No signature for ".' + ext + '" files; type is an extension-based guess.' });
      }
    }
    if (type.category === 'executable') w.push({ level: 'info', text: 'Executable code. FileDetective only reads it as data and never runs it.' });
    var h = latin1(head);
    if (type.id === 'ole2' && /VBA|_VBA_PROJECT|Macros/.test(h)) w.push({ level: 'warn', text: 'Contains VBA macro markers. Macros are never run here.' });
    if ((type.id === 'docx' || type.id === 'xlsx' || type.id === 'pptx') && (type.zipNames ? type.zipNames.some(function (n) { return /vbaProject\.bin$/.test(n); }) : h.indexOf('vbaProject.bin') !== -1)) w.push({ level: 'warn', text: 'Contains vbaProject.bin (macros). Macros are never run here.' });
    return w;
  }

  function analyzeBytes(head, name, size, tail) {
    var dot = name.lastIndexOf('.');
    var ext = dot > 0 ? name.slice(dot + 1).toLowerCase() : '';
    var type = detectType(head, ext, size, tail);
    var warnings = nameWarnings(name, ext, type).concat(mismatchWarnings(type, ext, head));
    if (size === 0) warnings.push({ level: 'info', text: 'File is empty.' });
    return {
      name: name, size: size, ext: ext,
      id: type.id, typeName: type.name, category: type.category, mime: type.mime,
      expectedExts: type.exts, reason: type.reason, confidence: type.confidence,
      encoding: type.encoding || null,
      entropy: entropy(head),
      warnings: warnings
    };
  }

  function analyzeFile(file) {
    return file.slice(0, HEAD_BYTES).arrayBuffer().then(function (buf) {
      var head = new Uint8Array(buf);
      var isZip = head[0] === 0x50 && head[1] === 0x4b && file.size > HEAD_BYTES;
      var tailP = isZip ? file.slice(Math.max(0, file.size - 262144)).arrayBuffer().then(function (tb) { return new Uint8Array(tb); }) : Promise.resolve(null);
      return tailP.then(function (tail) {
        var r = analyzeBytes(head, file.name, file.size, tail);
        r.lastModified = file.lastModified;
        r.browserMime = file.type || '';
        return r;
      });
    });
  }

  var api = { analyzeBytes: analyzeBytes, analyzeFile: analyzeFile, HEAD_BYTES: HEAD_BYTES };
  global.FDDetect = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
