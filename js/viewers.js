// fdcraft — viewers.js
// Adaptive viewer: renders each file by detected category.
(function (global) {
  'use strict';

  function el(tag, attrs, children) {
    var e = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      if (k === 'text') e.textContent = attrs[k];
      else if (k === 'html') e.innerHTML = attrs[k]; // only used with our own safe strings
      else e.setAttribute(k, attrs[k]);
    }
    if (children) children.forEach(function (c) { if (c) e.appendChild(c); });
    return e;
  }

  function fmtSize(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }

  // --- Hex dump view ---
  function hexView(file) {
    return new Promise(function (resolve) {
      var r = new FileReader();
      r.onload = function () {
        var b = new Uint8Array(r.result);
        var wrap = el('div', { class: 'hexview' });
        var ROW = 16, LIMIT = 4096; // cap render at 4KB for perf
        var frag = document.createDocumentFragment();
        for (var off = 0; off < Math.min(b.length, LIMIT); off += ROW) {
          var row = el('div', { class: 'hexrow' });
          var hex = '', ascii = '';
          for (var i = 0; i < ROW; i++) {
            var v = off + i < b.length ? b[off + i] : null;
            hex += v === null ? '' : ('0' + v.toString(16)).slice(-2) + ' ';
            ascii += v === null ? '' : (v >= 32 && v < 127 ? String.fromCharCode(v) : '.');
          }
          row.appendChild(el('span', { class: 'hexoff', text: ('00000000' + off.toString(16)).slice(-8) }));
          row.appendChild(el('span', { class: 'hexbytes', text: hex }));
          row.appendChild(el('span', { class: 'hexascii', text: ascii }));
          frag.appendChild(row);
        }
        wrap.appendChild(frag);
        if (b.length > LIMIT) wrap.appendChild(el('p', { class: 'note', text: 'Showing first ' + LIMIT + ' bytes of ' + fmtSize(b.length) + '.' }));
        resolve(wrap);
      };
      r.readAsArrayBuffer(file.slice(0, 65536));
    });
  }

  // --- ZIP central-directory listing (store + deflate names only) ---
  function zipListing(file) {
    return new Promise(function (resolve) {
      var r = new FileReader();
      r.onload = function () {
        var b = new Uint8Array(r.result);
        var entries = [];
        // Find EOCDR (scan last 64KB)
        var start = Math.max(0, b.length - 65557);
        for (var i = b.length - 22; i >= start; i--) {
          if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 0x05 && b[i + 3] === 0x06) {
            var count = b[i + 10] | (b[i + 11] << 8);
            var cdOff = (b[i + 16] | (b[i + 17] << 8) | (b[i + 18] << 16) | (b[i + 19] << 24)) >>> 0;
            var p = cdOff;
            for (var n = 0; n < count && entries.length < 5000; n++) {
              if (b[p] === 0x50 && b[p + 1] === 0x4b && b[p + 2] === 0x01 && b[p + 3] === 0x02) {
                var nLen = b[p + 28] | (b[p + 29] << 8);
                var cSize = (b[p + 24] | (b[p + 25] << 8) | (b[p + 26] << 16) | (b[p + 27] << 24)) >>> 0;
                var uSize = (b[p + 20] | (b[p + 21] << 8) | (b[p + 22] << 16) | (b[p + 23] << 24)) >>> 0;
                try {
                  var name = new TextDecoder('utf-8').decode(b.slice(p + 46, p + 46 + nLen));
                  entries.push({ name: name, compressed: cSize, size: uSize });
                } catch (e) { entries.push({ name: '(decode error)', compressed: cSize, size: uSize }); }
                p += 46 + nLen + (b[p + 30] | (b[p + 31] << 8)) + (b[p + 32] | (b[p + 33] << 8));
              } else break;
            }
            break;
          }
        }
        resolve(entries);
      };
      r.readAsArrayBuffer(file);
    });
  }

  // --- JSON pretty view ---
  function jsonView(text) {
    try {
      var obj = JSON.parse(text);
      return el('pre', { class: 'jsonview', text: JSON.stringify(obj, null, 2) });
    } catch (e) {
      return el('pre', { class: 'textview', text: text });
    }
  }

  // --- CSV table view ---
  function csvView(text) {
    var rows = text.split(/\r?\n/).filter(function (r) { return r.trim(); });
    if (!rows.length) return el('p', { class: 'note', text: 'Empty file.' });
    var table = el('table', { class: 'csvtable' });
    var thead = el('thead'), tbody = el('tbody');
    var headCells = rows[0].split(',');
    var hr = el('tr');
    headCells.forEach(function (c) { hr.appendChild(el('th', { text: c.trim() })); });
    thead.appendChild(hr);
    rows.slice(1, 2000).forEach(function (line) {
      var tr = el('tr');
      line.split(',').forEach(function (c) { tr.appendChild(el('td', { text: c.trim() })); });
      tbody.appendChild(tr);
    });
    table.appendChild(thead); table.appendChild(tbody);
    var wrap = el('div', { class: 'csvwrap' }, [table]);
    if (rows.length > 2001) wrap.appendChild(el('p', { class: 'note', text: 'Showing first 2000 of ' + rows.length + ' rows.' }));
    return wrap;
  }

  global.FDViewers = {
    hexView: hexView,
    zipListing: zipListing,
    jsonView: jsonView,
    csvView: csvView,
    fmtSize: fmtSize,
    el: el
  };
})(window);
