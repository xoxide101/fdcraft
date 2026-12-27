// fdcraft — viewers.js
// Builds DOM for each tab. All file-derived strings go through textContent
// (never innerHTML) and file content is never executed.
(function (global) {
  'use strict';

  var TEXT_LIMIT = 1024 * 1024;
  var STRINGS_SCAN = 8 * 1024 * 1024;

  function el(tag, attrs, kids) {
    var e = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      if (k === 'text') e.textContent = attrs[k];
      else e.setAttribute(k, attrs[k]);
    }
    (kids || []).forEach(function (c) { if (c) e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
    return e;
  }
  function fmtSize(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }
  function note(text, cls) { return el('p', { class: 'note ' + (cls || ''), text: text }); }
  function badge(tier) { return el('span', { class: 'badge', text: tier }); }
  function safeName(s) { return String(s).replace(/[\u202a-\u202e\u2066-\u2069]/g, '\u26a0'); }

  function readText(blob, enc) {
    return blob.slice(0, TEXT_LIMIT).arrayBuffer().then(function (b) {
      return new TextDecoder(enc || 'utf-8', { fatal: false }).decode(b);
    });
  }

  // ---------- Hex ----------
  function hexView(blob) {
    var PAGE = 4096, off = 0, wrap = el('div', { class: 'hexwrap' }), pre = el('pre', { class: 'hexview' }), status = el('span', { class: 'note' });
    var goto = el('input', { type: 'text', placeholder: 'offset (hex 0x… or dec)', 'aria-label': 'Go to offset', size: 18 });
    var prev = el('button', { type: 'button', text: '◀ Prev' }), next = el('button', { type: 'button', text: 'Next ▶' });
    var seq = 0;
    function load() {
      var mine = ++seq, at = off;
      blob.slice(at, at + PAGE).arrayBuffer().then(function (buf) {
        if (mine !== seq) return;
        var b = new Uint8Array(buf), lines = [];
        for (var o = 0; o < b.length; o += 16) {
          var hx = '', as = '';
          for (var i = 0; i < 16; i++) {
            if (o + i < b.length) { var v = b[o + i]; hx += ('0' + v.toString(16)).slice(-2) + ' '; as += v >= 32 && v < 127 ? String.fromCharCode(v) : '.'; }
            else hx += '   ';
            if (i === 7) hx += ' ';
          }
          lines.push(('00000000' + (at + o).toString(16)).slice(-8) + '  ' + hx + ' |' + as + '|');
        }
        pre.textContent = lines.join('\n') || '(empty)';
        status.textContent = ' ' + at.toLocaleString() + ' – ' + (at + b.length).toLocaleString() + ' of ' + blob.size.toLocaleString() + ' bytes';
        prev.disabled = at === 0; next.disabled = at + PAGE >= blob.size;
      });
    }
    prev.onclick = function () { off = Math.max(0, off - PAGE); load(); };
    next.onclick = function () { off += PAGE; load(); };
    goto.onkeydown = function (e) {
      if (e.key !== 'Enter') return;
      var v = Number(goto.value.trim()); if (isNaN(v) || v < 0) return;
      off = Math.min(Math.floor(v / 16) * 16, Math.max(0, Math.floor((blob.size - 1) / 16) * 16)); load();
    };
    wrap.appendChild(el('div', { class: 'toolbar' }, [prev, next, goto, status]));
    wrap.appendChild(pre);
    load();
    return Promise.resolve(wrap);
  }

  // ---------- Strings ----------
  function extractStrings(b, min) {
    var out = [], cur = '';
    for (var i = 0; i < b.length; i++) {
      var c = b[i];
      if (c >= 32 && c < 127) cur += String.fromCharCode(c);
      else { if (cur.length >= min) out.push(cur); cur = ''; }
      if (out.length >= 3000) break;
    }
    if (cur.length >= min && out.length < 3000) out.push(cur);
    return out;
  }
  function stringsView(blob) {
    return blob.slice(0, STRINGS_SCAN).arrayBuffer().then(function (buf) {
      var s = extractStrings(new Uint8Array(buf), 6);
      var w = el('div');
      w.appendChild(note(s.length + ' ASCII strings (≥6 chars)' + (blob.size > STRINGS_SCAN ? ' in the first ' + fmtSize(STRINGS_SCAN) : '') + (s.length >= 3000 ? ' — limited to the first 3000' : '') + '.'));
      w.appendChild(el('pre', { class: 'textview', text: s.join('\n') }));
      return w;
    });
  }

  // ---------- Text ----------
  function parseCSV(text, delim) {
    var rows = [], row = [], cur = '', q = false, i, c;
    for (i = 0; i < text.length; i++) {
      c = text[i];
      if (q) { if (c === '"' && text[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') q = false; else cur += c; }
      else if (c === '"') q = true;
      else if (c === delim) { row.push(cur); cur = ''; }
      else if (c === '\n' || c === '\r') {
        if (c === '\r' && text[i + 1] === '\n') i++;
        row.push(cur); cur = ''; if (row.length > 1 || row[0].trim()) rows.push(row); row = [];
      } else cur += c;
    }
    row.push(cur); if (row.length > 1 || row[0].trim()) rows.push(row);
    return rows;
  }
  function csvTable(text, delim) {
    var rows = parseCSV(text, delim), cap = 2000, colCap = 200, cellCap = 100000, cells = 0, colTrunc = false;
    var tbl = el('table', { class: 'csvtable' }), head = el('tr');
    (rows[0] || []).forEach(function (c, ci) { if (ci >= colCap) { colTrunc = true; return; } head.appendChild(el('th', { text: c })); });
    tbl.appendChild(el('thead', null, [head]));
    var body = el('tbody');
    var shown = 0;
    rows.slice(1, cap + 1).some(function (r) {
      if (cells >= cellCap) return true;
      var tr = el('tr'); r.forEach(function (c, ci) { if (ci >= colCap) { colTrunc = true; return; } cells++; tr.appendChild(el('td', { text: c })); }); body.appendChild(tr); shown++; return false;
    });
    tbl.appendChild(body);
    var w = el('div', { class: 'csvwrap' }, [tbl]);
    if (shown < rows.length - 1 || colTrunc) w.appendChild(note('Table truncated: showing ' + shown + ' of ' + Math.max(0, rows.length - 1) + ' rows' + (colTrunc ? ' and the first ' + colCap + ' columns' : '') + '. Use Raw for everything.'));
    return w;
  }  function textView(blob, info) {
    var enc = info.encoding || 'utf-8';
    return readText(blob, enc).then(function (text) {
      var w = el('div');
      if (blob.size > TEXT_LIMIT) w.appendChild(note('Showing the first ' + fmtSize(TEXT_LIMIT) + ' of ' + fmtSize(blob.size) + '. Use the Hex tab to page through the rest.', 'warn'));
      var body = el('pre', { class: 'textview', text: text });
      var isCSV = info.ext === 'csv' || info.ext === 'tsv', isJSON = info.id === 'json' || info.ext === 'json';
      if (isJSON || isCSV) {
        var bar = el('div', { class: 'toolbar' }), raw = el('button', { type: 'button', text: 'Raw' }), nice = el('button', { type: 'button', text: isJSON ? 'Pretty' : 'Table' });
        var holder = el('div', null, [body]);
        raw.onclick = function () { holder.textContent = ''; holder.appendChild(body); };
        nice.onclick = function () {
          holder.textContent = '';
          if (isJSON) { try { holder.appendChild(el('pre', { class: 'textview', text: JSON.stringify(JSON.parse(text), null, 2) })); } catch (e) { holder.appendChild(note('Not valid JSON (file may be truncated): ' + e.message, 'warn')); } }
          else holder.appendChild(csvTable(text, info.ext === 'tsv' ? '\t' : ','));
        };
        bar.appendChild(raw); bar.appendChild(nice); w.appendChild(bar); w.appendChild(holder);
        nice.click();
      } else w.appendChild(body);
      return w;
    });
  }

  // ---------- Images / media ----------
  function imageFromBlob(blob, info, ctx) {
    var type = info.mime && /^image\//.test(info.mime) ? info.mime : (info.browserMime || '');
    var url = URL.createObjectURL(blob.slice(0, blob.size, type));
    ctx.cleanups.push(function () { URL.revokeObjectURL(url); });
    return new Promise(function (resolve, reject) {
      var im = new Image();
      im.alt = safeName(info.name); im.className = 'preview-img';
      im.onload = function () { resolve({ im: im, w: im.naturalWidth, h: im.naturalHeight }); };
      im.onerror = function () { reject(new Error('This browser cannot decode this image format natively.')); };
      im.src = url;
    });
  }
  function previewResultNode(r, ctx, name) {
    var w = el('div', { class: 'previewbox' });
    w.appendChild(el('div', { class: 'tierline' }, [badge(r.tier), el('span', { class: 'note', text: ' ' + r.label })]));
    if (r.canvas) { r.canvas.className = 'preview-img'; w.appendChild(r.canvas); }
    else {
      ctx.cleanups.push(function () { URL.revokeObjectURL(r.url); });
      var im = el('img', { class: 'preview-img', alt: 'Embedded preview of ' + safeName(name), src: r.url });
      w.appendChild(im);
    }
    return w;
  }
  function imageView(blob, info, ctx) {
    if (info.id === 'tiff' || /^(raw-|ext-)/.test(info.id) || info.id === 'cr3' || info.id === 'heic' || info.id === 'jxl' || info.id === 'jxl2' || info.id === 'dds' || info.id === 'exr' || info.id === 'icns') {
      return imageFromBlob(blob, info, ctx).then(wrapImg, function () { return embeddedFallback(blob, info, ctx, 'The browser cannot decode ' + info.typeName + ' directly. '); });
    }
    return imageFromBlob(blob, info, ctx).then(wrapImg, function (e) {
      return el('div', null, [note(e.message + ' The Hex and Info tabs still work.', 'warn')]);
    });
    function wrapImg(r) {
      var w = el('div', { class: 'previewbox' });
      w.appendChild(el('div', { class: 'tierline' }, [badge('Exact'), el('span', { class: 'note', text: ' ' + r.w + ' × ' + r.h + ' px' + (info.id === 'svg' ? ' · SVG shown as an image; scripts never run' : '') })]));
      w.appendChild(r.im);
      return w;
    }
  }
  function embeddedFallback(blob, info, ctx, prefix) {
    return global.FDPreviews.extract(blob, info).then(function (r) {
      var n = previewResultNode(r, ctx, info.name);
      n.insertBefore(note(prefix || '', 'warn'), n.firstChild);
      return n;
    }, function (e) {
      return unsupported(info, (prefix || '') + e.message);
    });
  }
  function unsupported(info, why) {
    return el('div', { class: 'unsupported' }, [
      el('h3', { text: 'Identified, but not drawn in the browser' }),
      note(info.typeName + ' · ' + fmtSize(info.size) + '. ' + (why || '')),
      note('What you can still do: see the Info tab (why it was identified), Hashes, Hex and Strings. Nothing was uploaded.')
    ]);
  }
  function mediaView(blob, info, ctx) {
    var tag = info.category === 'video' ? 'video' : 'audio';
    var url = URL.createObjectURL(blob.slice(0, blob.size, info.mime));
    ctx.cleanups.push(function () { URL.revokeObjectURL(url); });
    var m = el(tag, { controls: 'controls', preload: 'metadata', src: url, class: 'preview-media' });
    var w = el('div', { class: 'previewbox' }, [m]), msg = note('');
    m.onerror = function () { msg.textContent = 'This browser cannot play ' + info.typeName + ' (codec/container unsupported). Metadata is in the Info and Hex tabs.'; msg.className = 'note warn'; };
    w.appendChild(msg);
    return Promise.resolve(w);
  }
  function pdfView(blob, info, ctx) {
    var url = URL.createObjectURL(blob.slice(0, blob.size, 'application/pdf'));
    ctx.cleanups.push(function () { URL.revokeObjectURL(url); });
    var w = el('div', { class: 'previewbox pdfbox' });
    if (info.id === 'ai') w.appendChild(el('div', { class: 'tierline' }, [badge('Exact (PDF-compatible stream)'), note(' Illustrator files saved with PDF compatibility show page 1; if the page looks blank the file was saved without it.')]));
    w.appendChild(el('iframe', { src: url, title: 'PDF preview of ' + safeName(info.name), class: 'pdfframe' }));
    w.appendChild(note('Rendered by the browser\'s built-in PDF viewer; nothing leaves your device.'));
    return Promise.resolve(w);
  }

  // ---------- Fonts ----------
  function fontView(blob, info, ctx) {
    var fam = 'fd-' + Math.random().toString(36).slice(2);
    if (blob.size > 64 * 1024 * 1024) return Promise.reject(new Error('Font is larger than 64 MB; preview skipped. Use Hex or Hashes.'));
    return blob.arrayBuffer().then(function (buf) { return new FontFace(fam, buf).load(); }).then(function (face) {
      document.fonts.add(face);
      ctx.cleanups.push(function () { document.fonts.delete(face); });
      var w = el('div', { class: 'fontbox' });
      w.appendChild(el('div', { class: 'tierline' }, [badge('Exact')]));
      ['ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz', '0123456789 .,;:!?&@#%()', 'The quick brown fox jumps over the lazy dog'].forEach(function (t, i) {
        var d = el('div', { class: 'specimen', text: t }); d.style.fontFamily = '"' + fam + '"'; d.style.fontSize = (i === 3 ? 28 : 36) + 'px'; w.appendChild(d);
      });
      return w;
    }, function (e) { return unsupported(info, 'Font could not be loaded: ' + e.message); });
  }

  // ---------- Archives ----------
  function archiveView(blob, info, ctx) {
    if (info.id === 'zip' || info.id === 'jar' || info.id === 'apk' || info.id === 'epub' || info.id === 'odf' || info.id === 'docx' || info.id === 'xlsx' || info.id === 'pptx' || info.id === 'ooxml' || info.id === 'cdr-zip' || info.id === 'sketch' || info.id === 'xd' || info.id === 'idml' || info.id === 'vsdx') {
      return global.FDZip.list(blob).then(function (r) {
        var w = el('div'), tbl = el('table', { class: 'csvtable' });
        var tot = r.entries.reduce(function (a, e) { return a + e.size; }, 0), enc = r.entries.filter(function (e) { return e.encrypted; }).length;
        w.appendChild(note(r.entries.length + ' entries · ' + fmtSize(tot) + ' uncompressed' + (enc ? ' · ' + enc + ' encrypted' : '') + (r.truncated ? ' · list truncated' : '') + (r.entries.length > 3000 ? ' · showing the first 3000' : '') + '. Click Open on an entry to analyse it as its own file.'));
        tbl.appendChild(el('thead', null, [el('tr', null, ['Name', 'Size', 'Packed', ''].map(function (h) { return el('th', { text: h }); }))]));
        var body = el('tbody');
        r.entries.slice(0, 3000).forEach(function (e) {
          var tr = el('tr'), btn = el('button', { type: 'button', text: 'Open' });
          btn.disabled = e.dir || e.encrypted || e.size === 0;
          btn.onclick = function () {
            btn.disabled = true;
            global.FDZip.extract(blob, e).then(function (bytes) {
              ctx.openFile(new File([bytes], e.name.split('/').pop() || 'entry', {}), info.name + ' ▸ ' + e.name);
            }).catch(function (err) { btn.textContent = err.message; });
          };
          tr.appendChild(el('td', { text: safeName(e.name) + (e.encrypted ? ' 🔒' : '') }));
          tr.appendChild(el('td', { text: fmtSize(e.size) })); tr.appendChild(el('td', { text: fmtSize(e.csize) })); tr.appendChild(el('td', null, [btn]));
          body.appendChild(tr);
        });
        tbl.appendChild(body); w.appendChild(el('div', { class: 'csvwrap' }, [tbl]));
        return w;
      }, function (e) { return unsupported(info, e.message); });
    }
    return Promise.resolve(unsupported(info, 'Listing the contents of ' + info.typeName + ' needs a decoder that is not bundled yet (planned: WASM libarchive).'));
  }

  // ---------- Office / documents ----------
  var NS_REL = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
  var NS_ODF_TEXT = 'urn:oasis:names:tc:opendocument:xmlns:text:1.0';
  function parseXml(bytes) {
    if (bytes.length > 32 * 1024 * 1024) throw new Error('XML part is larger than 32 MB; skipped.');
    var doc = new DOMParser().parseFromString(new TextDecoder('utf-8').decode(bytes), 'application/xml');
    if (doc.getElementsByTagName('parsererror').length) throw new Error('XML parse error');
    return doc;
  }
  function byLocal(root, name) { return root.getElementsByTagNameNS('*', name); }
  // Text of an element's own runs, skipping phonetic annotations (rPh).
  function runsText(node) {
    var ts = byLocal(node, 't'), s = '';
    for (var i = 0; i < ts.length; i++) {
      var p = ts[i].parentNode, skip = false;
      while (p && p !== node) { if (p.localName === 'rPh') { skip = true; break; } p = p.parentNode; }
      if (!skip) s += ts[i].textContent;
    }
    return s;
  }
  function resolveRel(base, target) {
    if (target.charAt(0) === '/') return target.slice(1);
    var parts = base.split('/'); parts.pop();
    target.split('/').forEach(function (seg) { if (seg === '..') parts.pop(); else if (seg && seg !== '.') parts.push(seg); });
    return parts.join('/');
  }
  function relTarget(relsDoc, id) {
    var rs = byLocal(relsDoc, 'Relationship');
    for (var i = 0; i < rs.length; i++) if (rs[i].getAttribute('Id') === id) return rs[i].getAttribute('Target');
    return null;
  }
  function xmlText(bytes, paraTag, textTag) {
    var doc = parseXml(bytes);
    var out = [], paras = byLocal(doc, paraTag);
    for (var i = 0; i < paras.length && i < 20000; i++) {
      var ts = byLocal(paras[i], textTag), s = '';
      for (var j = 0; j < ts.length; j++) s += ts[j].textContent;
      out.push(s);
    }
    return out;
  }
  function odfText(bytes) {
    var all = parseXml(bytes).getElementsByTagNameNS(NS_ODF_TEXT, '*'), out = [];
    for (var i = 0; i < all.length && out.length < 20000; i++) if (all[i].localName === 'p' || all[i].localName === 'h') out.push(all[i].textContent);
    return out;
  }
  function zipEntryBytes(blob, name) {
    return global.FDZip.list(blob).then(function (r) {
      var e = r.entries.filter(function (x) { return x.name === name; })[0];
      if (!e) throw new Error('Missing ' + name);
      return global.FDZip.extract(blob, e);
    });
  }
  // Slide order comes from presentation.xml's sldIdLst, not from the slideN.xml file names.
  function pptxSlideOrder(blob, entries) {
    var byName = {}; entries.forEach(function (e) { byName[e.name] = e; });
    var fallback = entries.filter(function (e) { return /^ppt\/slides\/slide\d+\.xml$/.test(e.name); }).sort(function (a, b) { return parseInt(a.name.match(/\d+/)[0], 10) - parseInt(b.name.match(/\d+/)[0], 10); });
    if (!byName['ppt/presentation.xml'] || !byName['ppt/_rels/presentation.xml.rels']) return Promise.resolve(fallback);
    return Promise.all([global.FDZip.extract(blob, byName['ppt/presentation.xml']), global.FDZip.extract(blob, byName['ppt/_rels/presentation.xml.rels'])]).then(function (x) {
      var ids = byLocal(parseXml(x[0]), 'sldId'), rels = parseXml(x[1]), out = [];
      for (var i = 0; i < ids.length; i++) {
        var tg = relTarget(rels, ids[i].getAttributeNS(NS_REL, 'id')), e = tg && byName[resolveRel('ppt/presentation.xml', tg)];
        if (e) out.push(e);
      }
      return out.length ? out : fallback;
    }).catch(function () { return fallback; });
  }
  function pptxText(blob, slides) {
    var budget = 32 * 1024 * 1024, out = [], chain = Promise.resolve();
    slides.forEach(function (e, i) {
      chain = chain.then(function () {
        budget -= e.size; if (budget < 0) throw new Error('slides exceed the 32 MB extraction limit');
        return global.FDZip.extract(blob, e).then(function (b) { out = out.concat(['— Slide ' + (i + 1) + ' —'], xmlText(b, 'p', 't')); });
      });
    });
    return chain.then(function () { return out; });
  }
  function docView(blob, info, ctx) {
    var id = info.id, p;
    if (id === 'docx') p = zipEntryBytes(blob, 'word/document.xml').then(function (b) { return xmlText(b, 'p', 't'); });
    else if (id === 'odf') p = zipEntryBytes(blob, 'content.xml').then(function (b) { return odfText(b); });
    else if (id === 'pptx') p = global.FDZip.list(blob).then(function (r) {
      return pptxSlideOrder(blob, r.entries).then(function (slides) { return pptxText(blob, slides.slice(0, 200)); });
    });
    else if (id === 'xlsx') p = xlsxRows(blob);
    else if (id === 'rtf') p = readText(blob).then(function (t) { return t.replace(/\\par[d]?/g, '\n').replace(/\{\\\*[^{}]*\}/g, '').replace(/\\'[0-9a-f]{2}/g, '?').replace(/\\[a-z]+-?\d* ?/gi, '').replace(/[{}]/g, '').split(/\n/); });
    else return embeddedFallback(blob, info, ctx, info.typeName + ' text extraction is not available for this type yet. ');
    return p.then(function (lines) {
      var w = el('div');
      w.appendChild(el('div', { class: 'tierline' }, [badge('Approximate'), note(' Text extracted from the document; formatting, images and layout are not reproduced.')]));
      w.appendChild(el('pre', { class: 'textview wrap', text: lines.filter(function (l, i) { return l.trim() || (lines[i - 1] || '').trim(); }).join('\n') || '(no text found)' }));
      return w;
    }, function (e) { return embeddedFallback(blob, info, ctx, 'Could not extract text (' + e.message + '). '); });
  }
  function xlsxRows(blob) {
    return global.FDZip.list(blob).then(function (r) {
      var byName = {}; r.entries.forEach(function (e) { byName[e.name] = e; });
      return firstSheetName(blob, byName).then(function (sname) {
      var sheet = byName[sname]; if (!sheet) throw new Error('worksheet not found');
      return Promise.all([byName['xl/sharedStrings.xml'] ? global.FDZip.extract(blob, byName['xl/sharedStrings.xml']) : Promise.resolve(null), global.FDZip.extract(blob, sheet)]).then(function (x) {
        var shared = x[0] ? Array.prototype.map.call(byLocal(parseXml(x[0]), 'si'), runsText) : [];
        var doc = parseXml(x[1]);
        var rows = byLocal(doc, 'row'), out = ['Sheet 1 (first 500 rows, values only):'];
        for (var i = 0; i < rows.length && i < 500; i++) {
          var cells = byLocal(rows[i], 'c'), vals = [];
          for (var j = 0; j < cells.length; j++) {
            var ref = /^([A-Z]+)/.exec(cells[j].getAttribute('r') || '');
            if (ref) { var col = 0; for (var q = 0; q < ref[1].length; q++) col = col * 26 + ref[1].charCodeAt(q) - 64; col--; if (col < 16384) while (vals.length < col) vals.push(''); }
            var v = byLocal(cells[j], 'v')[0], t = cells[j].getAttribute('t');
            var is = byLocal(cells[j], 'is')[0];
            vals.push(t === 's' && v ? (shared[+v.textContent] || '') : t === 'inlineStr' && is ? runsText(is) : v ? v.textContent : is ? runsText(is) : '');
          }
          out.push(vals.join('\t'));
        }
        return out;
      });
      });
    });
  }
  function firstSheetName(blob, byName) {
    if (!byName['xl/workbook.xml'] || !byName['xl/_rels/workbook.xml.rels']) return Promise.resolve('xl/worksheets/sheet1.xml');
    return Promise.all([global.FDZip.extract(blob, byName['xl/workbook.xml']), global.FDZip.extract(blob, byName['xl/_rels/workbook.xml.rels'])]).then(function (x) {
      var sh = byLocal(parseXml(x[0]), 'sheet')[0]; if (!sh) return 'xl/worksheets/sheet1.xml';
      var tg = relTarget(parseXml(x[1]), sh.getAttributeNS(NS_REL, 'id'));
      return tg ? resolveRel('xl/workbook.xml', tg) : 'xl/worksheets/sheet1.xml';
    });
  }

  // ---------- Executables (static only) ----------
  function u16le(b, o) { return b[o] | (b[o + 1] << 8); }
  function u32le(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }
  function executableView(blob, info) {
    return blob.slice(0, 65536).arrayBuffer().then(function (buf) {
      var b = new Uint8Array(buf), rows = [];
      if (info.id === 'pe') {
        var pe = u32le(b, 0x3c), nsec = u16le(b, pe + 6), opt = u16le(b, pe + 20), ts = u32le(b, pe + 8);
        var magic = u16le(b, pe + 24), sub = u16le(b, pe + 24 + 68);
        rows.push(['Format', magic === 0x20b ? 'PE32+ (64-bit)' : 'PE32 (32-bit)'], ['Compiled', new Date(ts * 1000).toISOString() + (ts === 0 ? ' (zeroed)' : ' (header claim, can be forged)')],
          ['Subsystem', { 1: 'Native', 2: 'Windows GUI', 3: 'Windows console', 9: 'Windows CE', 10: 'EFI app' }[sub] || String(sub)], ['Entry point RVA', '0x' + u32le(b, pe + 24 + 16).toString(16)], ['Sections', String(nsec)]);
        var sp = pe + 24 + opt;
        for (var i = 0; i < nsec && i < 96 && sp + 40 * (i + 1) <= b.length; i++) {
          var o = sp + 40 * i, nm = ''; for (var k = 0; k < 8 && b[o + k]; k++) nm += String.fromCharCode(b[o + k]);
          rows.push(['  section ' + nm.replace(/[^\x20-\x7e]/g, '?'), 'virtual ' + fmtSize(u32le(b, o + 8)) + ' · raw ' + fmtSize(u32le(b, o + 16)) + ' · flags 0x' + u32le(b, o + 36).toString(16)]);
        }
      } else if (info.id === 'elf') {
        var le = b[5] === 1;
        rows.push(['Class', b[4] === 2 ? '64-bit' : '32-bit'], ['Endianness', le ? 'little' : 'big'], ['Type', { 1: 'relocatable', 2: 'executable', 3: 'shared object', 4: 'core' }[le ? u16le(b, 16) : (b[16] << 8 | b[17])] || '?'],
          ['Machine', { 3: 'x86', 62: 'x86-64', 40: 'ARM', 183: 'AArch64', 243: 'RISC-V' }[le ? u16le(b, 18) : (b[18] << 8 | b[19])] || String(u16le(b, 18))]);
      } else rows.push(['Details', 'Header parsing for ' + info.typeName + ' is not implemented yet; see Hex and Strings.']);
      var w = el('div');
      w.appendChild(note('⚠ Executable file. FileDetective shows static header data only and never runs it.', 'warn'));
      var t = el('table', { class: 'csvtable' }); rows.forEach(function (r) { t.appendChild(el('tr', null, [el('th', { text: r[0] }), el('td', { text: r[1] })])); });
      w.appendChild(t); return w;
    });
  }

  function sqliteView(blob, info) {
    return blob.slice(0, 100).arrayBuffer().then(function (buf) {
      var b = new Uint8Array(buf), ps = (b[16] << 8) | b[17]; if (ps === 1) ps = 65536;
      var pages = ((b[28] << 24) | (b[29] << 16) | (b[30] << 8) | b[31]) >>> 0;
      var rows = [['Page size', ps + ' bytes'], ['Pages (header)', String(pages)], ['Text encoding', { 1: 'UTF-8', 2: 'UTF-16le', 3: 'UTF-16be' }[(b[56] << 24 | b[57] << 16 | b[58] << 8 | b[59]) >>> 0] || '?'], ['User version', String(((b[60] << 24) | (b[61] << 16) | (b[62] << 8) | b[63]) >>> 0)]];
      var w = el('div'); w.appendChild(note('Header facts only. A table browser (sql.js WASM) is planned; see Strings for readable content.'));
      var t = el('table', { class: 'csvtable' }); rows.forEach(function (r) { t.appendChild(el('tr', null, [el('th', { text: r[0] }), el('td', { text: r[1] })])); });
      w.appendChild(t); return w;
    });
  }

  // ---------- Info & hashes ----------
  function infoView(info, bytesHeadHex) {
    var w = el('div'), t = el('table', { class: 'csvtable' });
    var rows = [['Name', safeName(info.name)], ['Detected type', info.typeName], ['Category', info.category], ['Confidence', info.confidence], ['Why', info.reason],
      ['MIME (by content)', info.mime], ['MIME (from browser, extension-based)', info.browserMime || '(none)'], ['Extension', info.ext ? '.' + info.ext : '(none)'],
      ['Expected extensions', info.expectedExts.length ? info.expectedExts.map(function (e) { return '.' + e; }).join(' ') : '—'], ['Size', fmtSize(info.size) + ' (' + info.size.toLocaleString() + ' bytes)'],
      ['Modified', info.lastModified ? new Date(info.lastModified).toLocaleString() : '—'], ['Entropy (first 64 KB)', info.entropy.toFixed(2) + ' / 8 bits' + (info.entropy > 7.5 ? ' — looks compressed or encrypted' : '')], ['First bytes', bytesHeadHex || '']];
    rows.forEach(function (r) { t.appendChild(el('tr', null, [el('th', { text: r[0] }), el('td', { text: r[1] })])); });
    w.appendChild(t); return w;
  }
  function hashesView(blob, ctx) {
    var w = el('div'), out = el('div'), prog = el('progress', { max: '1', value: '0' }), btn = el('button', { type: 'button', text: 'Compute hashes' });
    var cancelled = false; ctx.cleanups.push(function () { cancelled = true; });
    function run() {
      btn.disabled = true; w.appendChild(prog);
      global.FDHash.hashBlob(blob, { onProgress: function (p) { prog.value = p; }, cancelled: function () { return cancelled; } }).then(function (h) {
        prog.remove(); out.textContent = '';
        var t = el('table', { class: 'csvtable' });
        [['SHA-256', h.sha256], ['SHA-1', h.sha1], ['MD5', h.md5], ['CRC32', h.crc32]].forEach(function (r) {
          var cp = el('button', { type: 'button', text: 'Copy' }); cp.onclick = function () {
            if (!navigator.clipboard) { cp.textContent = 'Copy unavailable'; return; }
            navigator.clipboard.writeText(r[1]).then(function () { cp.textContent = 'Copied'; }, function () { cp.textContent = 'Copy failed'; });
          };
          t.appendChild(el('tr', null, [el('th', { text: r[0] }), el('td', { class: 'mono', text: r[1] }), el('td', null, [cp])]));
        });
        out.appendChild(t);
        var cmp = el('input', { type: 'text', placeholder: 'Paste a hash to compare', size: 70, 'aria-label': 'Hash to compare' }), res = el('span', { class: 'note' });
        cmp.oninput = function () { var v = cmp.value.trim().toLowerCase().replace(/\s/g, ''); if (!v) { res.textContent = ''; return; } var hit = Object.keys(h).filter(function (k) { return h[k] === v; })[0]; res.textContent = hit ? '✓ matches ' + hit.toUpperCase() : '✗ no match'; res.className = 'note ' + (hit ? 'ok' : 'warn'); };
        out.appendChild(el('div', { class: 'toolbar' }, [cmp, res]));
        out.appendChild(note('Computed locally. SHA-512 and fuzzy hashes are planned.'));
      }).catch(function (e) { prog.remove(); out.textContent = e.message === 'cancelled' ? '' : 'Hashing failed: ' + e.message; });
    }
    btn.onclick = run; w.appendChild(btn); w.appendChild(out);
    if (blob.size <= 64 * 1024 * 1024) run(); else w.appendChild(note('Large file (' + fmtSize(blob.size) + '): click to start hashing.'));
    return w;
  }

  // ---------- Dispatcher ----------
  function preview(blob, info, ctx) {
    var c = info.category, id = info.id;
    if (info.size === 0) return Promise.resolve(note('Empty file.'));
    if (id === 'pdf' || id === 'ai') return pdfView(blob, info, ctx);
    if (id === 'psd' || id === 'cdr' || id === 'ai-ps' || id === 'eps' || id === 'eps-dos' || id === 'dwg' || id === 'cdr-zip' || id === 'sketch' || id === 'xd' || id === 'idml')
      return embeddedFallback(blob, info, ctx, '').then(function (n) {
        if (id === 'psd' || id === 'cdr' || id === 'cdr-zip') n.appendChild(note(id === 'psd' ? '' : 'Full vector rendering of CorelDRAW needs a bundled libcdr WASM decoder (not included yet). Only the embedded preview is shown.')); return n;
      });
    if (c === 'design') return embeddedFallback(blob, info, ctx, '');
    if (c === 'image') return imageView(blob, info, ctx);
    if (c === 'audio' || c === 'video') return mediaView(blob, info, ctx);
    if (c === 'font') return fontView(blob, info, ctx);
    if (c === 'archive') return archiveView(blob, info, ctx);
    if (id === 'docx' || id === 'xlsx' || id === 'pptx' || id === 'odf' || id === 'rtf') return docView(blob, info, ctx);
    if (id === 'epub' || id === 'ooxml' || id === 'vsdx') return embeddedFallback(blob, info, ctx, '');
    if (c === 'executable') return executableView(blob, info);
    if (id === 'sqlite') return sqliteView(blob, info);
    if ((c === 'text' || c === 'code' || c === 'data') && info.encoding) return textView(blob, info);
    return Promise.resolve(unsupported(info, 'No viewer for this type yet.'));
  }

  global.FDViewers = { preview: preview, infoView: infoView, hashesView: hashesView, hexView: hexView, stringsView: stringsView, fmtSize: fmtSize, el: el, extractStrings: extractStrings };
  if (typeof module !== 'undefined' && module.exports) module.exports = global.FDViewers;
})(typeof window !== 'undefined' ? window : globalThis);
