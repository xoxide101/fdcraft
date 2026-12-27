// fdcraft — detect.js
// Detection engine: magic bytes + extension hints + ZIP first-entry sniffing.
(function (global) {
  'use strict';

  var HEAD_BYTES = 65536; // read first 64KB for analysis

  function hexAt(bytes, offset, hexStr) {
    // hexStr: hex string, offset: byte offset. Returns true if matches.
    if (!hexStr) return false;
    var len = hexStr.length / 2;
    if (offset + len > bytes.length) return false;
    for (var i = 0; i < len; i++) {
      var b = parseInt(hexStr.substr(i * 2, 2), 16);
      if (bytes[offset + i] !== b) return false;
    }
    return true;
  }

  function bytesToHex(bytes, start, len) {
    var out = '';
    for (var i = start; i < Math.min(start + len, bytes.length); i++) {
      out += ('0' + bytes[i].toString(16)).slice(-2);
    }
    return out;
  }

  // Read first local-file-header name from a ZIP stream (uncompressed entry names).
  // Local file header: PK\x03\x04 then name length at offset 26 (2 bytes LE).
  function zipFirstEntryName(bytes) {
    if (!hexAt(bytes, 0, '504b0304')) return null;
    var nameLen = bytes[26] | (bytes[27] << 8);
    var extraLen = bytes[28] | (bytes[29] << 8);
    if (nameLen <= 0 || nameLen > 512) return null;
    try {
      return new TextDecoder('utf-8').decode(bytes.slice(30, 30 + nameLen));
    } catch (e) { return null; }
  }

  function looksLikeText(bytes) {
    // Sample first 4KB; count control chars (excluding \t \n \r \f \0-ish).
    var sample = Math.min(bytes.length, 4096);
    var suspicious = 0;
    for (var i = 0; i < sample; i++) {
      var b = bytes[i];
      if (b === 0) return false; // NUL → binary
      if (b < 9 || (b > 13 && b < 32)) suspicious++;
    }
    return sample > 0 && (suspicious / sample) < 0.05;
  }

  function decodeTextSample(bytes, maxChars) {
    var sample = bytes.slice(0, Math.min(bytes.length, maxChars || 4096));
    try { return new TextDecoder('utf-8', { fatal: false }).decode(sample); }
    catch (e) { return ''; }
  }

  // Classify a ZIP-based file by its first entry name.
  function classifyZip(entryName, ext) {
    if (!entryName) return { name: 'ZIP archive', category: 'archive' };
    if (entryName === 'mimetype') return { name: 'EPUB', category: 'document' };
    if (entryName === '[Content_Types].xml') return { name: 'OOXML document (docx/xlsx/pptx)', category: 'document' };
    if (entryName.indexOf('META-INF/') === 0) {
      if (ext === 'apk') return { name: 'APK (Android)', category: 'archive' };
      return { name: 'JAR (Java)', category: 'archive' };
    }
    return { name: 'ZIP archive', category: 'archive' };
  }

  function analyzeFile(file) {
    return new Promise(function (resolve, reject) {
      var reader = new FileReader();
      reader.onload = function () {
        var bytes = new Uint8Array(reader.result);
        var ext = (file.name.split('.').pop() || '').toLowerCase();
        var result = {
          name: file.name,
          size: file.size,
          ext: ext,
          mime: file.type || '(none)',
          lastModified: file.lastModified,
          category: 'unknown',
          typeName: 'Unknown',
          confidence: 'low',
          matches: [],
          hexHead: bytesToHex(bytes, 0, 32),
          textPreview: null,
          zipEntry: null
        };

        // 1) Magic-byte signature matching
        var SIGS = global.FDSignatures.SIGNATURES;
        for (var i = 0; i < SIGS.length; i++) {
          var s = SIGS[i];
          for (var j = 0; j < s.sigs.length; j++) {
            var pair = s.sigs[j];
            var hex = pair[0], off = pair[1];
            if (hex === '' && off === -1) {
              // special checks handled below (tar, etc.)
              continue;
            }
            if (hexAt(bytes, off, hex)) {
              result.matches.push({ name: s.name, category: s.category, offset: off });
            }
          }
          // TAR special check: "ustar" at offset 257
          if (s.name === 'TAR' && bytesToHex(bytes, 257, 5) === '7573746172') {
            result.matches.push({ name: 'TAR archive', category: 'archive', offset: 257 });
          }
        }

        // 2) ZIP first-entry sniffing (EPUB vs OOXML vs JAR vs plain ZIP)
        if (hexAt(bytes, 0, '504b0304')) {
          var entry = zipFirstEntryName(bytes);
          result.zipEntry = entry;
          var zc = classifyZip(entry, ext);
          result.matches.push({ name: zc.name + ' (first entry: ' + (entry || '?') + ')', category: zc.category, offset: 0 });
          result.category = zc.category;
          result.typeName = zc.name;
          result.confidence = 'high';
        }

        // 3) Text detection fallback
        if (result.confidence !== 'high' && looksLikeText(bytes)) {
          result.textPreview = decodeTextSample(bytes);
          var hint = global.FDSignatures.EXT_HINTS[ext];
          if (hint) {
            result.category = hint.category;
            result.typeName = hint.name;
          } else {
            result.category = 'text';
            result.typeName = 'Plain text';
          }
          result.confidence = result.confidence === 'high' ? 'high' : 'medium';
        }

        // 4) If still unknown, use best match or extension hints
        if (result.confidence !== 'high') {
          if (result.matches.length) {
            // Use first match; prefer exact ext agreement
            var best = result.matches[0];
            for (var k = 0; k < result.matches.length; k++) {
              if (result.matches[k].name.indexOf(ext) !== -1) { best = result.matches[k]; break; }
            }
            result.category = best.category;
            result.typeName = best.name;
            result.confidence = 'medium';
          } else if (ext && global.FDSignatures.EXT_HINTS[ext]) {
            var h = global.FDSignatures.EXT_HINTS[ext];
            result.category = h.category;
            result.typeName = h.name;
            result.confidence = 'low';
          }
        }

        resolve(result);
      };
      reader.onerror = function () { reject(reader.error); };
      reader.readAsArrayBuffer(file.slice(0, HEAD_BYTES));
    });
  }

  global.FDDetect = { analyzeFile: analyzeFile, looksLikeText: looksLikeText };
})(window);
