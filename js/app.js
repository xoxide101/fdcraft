// fdcraft — app.js
// State, file list, tabs. Nothing is uploaded; there is no network code here.
(function () {
  'use strict';
  var V = FDViewers, el = V.el;
  var items = [], selected = null, renderCtx = null, seq = 0, token = 0;

  var $ = function (id) { return document.getElementById(id); };
  var listEl = $('filelist'), paneEl = $('pane'), tabsEl = $('tabs'), headEl = $('filehead'), emptyEl = $('empty'), dropEl = $('dropzone'), statusEl = $('status');
  var currentTab = 'preview';
  var TABS = [['preview', 'Preview'], ['info', 'Info'], ['hashes', 'Hashes'], ['hex', 'Hex'], ['strings', 'Strings']];

  function say(msg) { statusEl.textContent = msg; }

  var queue = [], running = 0, MAX_PARALLEL = 4, listTimer = 0;
  function pump() {
    while (running < MAX_PARALLEL && queue.length) {
      (function (it) {
        running++;
        FDDetect.analyzeFile(it.file).then(function (r) { it.info = r; }, function (err) { it.error = err.message || String(err); }).then(function () {
          running--; scheduleList();
          if (selected === it) select(it);
          pump();
        });
      })(queue.shift());
    }
  }
  function scheduleList() { if (!listTimer) listTimer = setTimeout(function () { listTimer = 0; renderList(); }, 60); }

  function addFiles(entries, skipped) {
    if (!entries.length) { say(skipped ? 'Nothing readable was dropped (' + skipped + ' skipped).' : 'No files found.'); return Promise.resolve([]); }
    var added = entries.map(function (e) {
      var it = { id: ++seq, file: e.file, path: e.path || e.file.name, label: e.label, info: null, error: null };
      items.push(it); queue.push(it); return it;
    });
    renderList(); pump();
    if (!selected) select(added[0]);
    say(entries.length + ' file' + (entries.length === 1 ? '' : 's') + ' added' + (skipped ? ' (' + skipped + ' skipped)' : '') + '. Everything stays on this device.');
    return Promise.resolve(added);
  }
  function sevOf(it) {
    var w = it.info ? it.info.warnings : [];
    return w.some(function (x) { return x.level === 'danger'; }) ? 'danger' : w.some(function (x) { return x.level === 'warn'; }) ? 'warn' : 'ok';
  }
  function label(s) { return String(s).replace(/[\u202a-\u202e\u2066-\u2069]/g, '\u26a0'); }
  function renderList() {
    var hadFocus = listEl.contains(document.activeElement), focusId = hadFocus && document.activeElement.dataset ? document.activeElement.dataset.id : null, toFocus = null;
    emptyEl.hidden = items.length > 0;
    listEl.textContent = '';
    items.forEach(function (it) {
      var sev = it.info ? sevOf(it) : 'pending';
      var li = el('li', { class: 'row sev-' + sev + (it === selected ? ' sel' : ''), tabindex: '0', role: 'option', 'aria-selected': it === selected ? 'true' : 'false', 'data-id': String(it.id) }, [
        el('span', { class: 'dot', title: sev }),
        el('span', { class: 'rname', text: label(it.label || it.path) }),
        el('span', { class: 'rtype', text: it.error ? 'error' : it.info ? it.info.typeName : '…' }),
        el('span', { class: 'rsize', text: V.fmtSize(it.file.size) })
      ]);
      li.title = it.info ? it.info.reason : '';
      li.onclick = function () { select(it); };
      li.onkeydown = function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(it); } };
      if (String(it.id) === focusId) toFocus = li;
      listEl.appendChild(li);
    });
    if (toFocus) toFocus.focus();
  }
  function newCtx() {
    var list = [], disposed = false;
    return {
      cleanups: { push: function (f) { if (disposed) { try { f(); } catch (e) { /* ignore */ } } else list.push(f); } },
      dispose: function () { disposed = true; list.splice(0).forEach(function (f) { try { f(); } catch (e) { /* ignore */ } }); }
    };
  }
  function runCleanups() { if (renderCtx) { renderCtx.dispose(); renderCtx = null; } token++; }

  function select(it) {
    selected = it; renderList(); runCleanups();
    if (!it.info) { headEl.textContent = ''; tabsEl.textContent = ''; paneEl.textContent = it.error ? 'Could not read file: ' + it.error : 'Analysing…'; return; }
    renderHead(it); renderTabs(); showTab(currentTab);
  }
  function renderHead(it) {
    var i = it.info;
    headEl.textContent = '';
    headEl.appendChild(el('div', { class: 'hline' }, [el('strong', { text: label(it.label || i.name) }), el('span', { class: 'chip', text: i.typeName }), el('span', { class: 'chip dim', text: V.fmtSize(i.size) })]));
    i.warnings.forEach(function (w) { headEl.appendChild(el('div', { class: 'warnbar ' + w.level, role: w.level === 'danger' ? 'alert' : 'note', text: (w.level === 'danger' ? '⛔ ' : w.level === 'warn' ? '⚠ ' : 'ℹ ') + w.text })); });
  }

  function renderTabs() {
    if (!tabsEl.children.length) {
      TABS.forEach(function (t) {
        var b = el('button', { type: 'button', role: 'tab', 'data-tab': t[0], text: t[1] });
        b.onclick = function () { currentTab = t[0]; renderTabs(); runCleanups(); showTab(t[0]); b.focus(); };
        tabsEl.appendChild(b);
      });
    }
    Array.prototype.forEach.call(tabsEl.children, function (b) { b.setAttribute('aria-selected', b.getAttribute('data-tab') === currentTab ? 'true' : 'false'); });
  }

  function showTab(tab) {
    var it = selected, my = ++token, c = newCtx(); renderCtx = c;
    var ctx = { cleanups: c.cleanups, openFile: function (file, lbl) {
      addFiles([{ file: file, path: file.name, label: lbl }], 0).then(function (added) { if (added[0] && items.indexOf(added[0]) !== -1) select(added[0]); });
    } };
    paneEl.textContent = 'Loading…';
    var p;
    try {
      if (tab === 'preview') p = V.preview(it.file, it.info, ctx);
      else if (tab === 'info') p = FDDetect.hexHead(it.file).then(function (h) { return V.infoView(it.info, h); });
      else if (tab === 'hashes') p = Promise.resolve(V.hashesView(it.file, ctx));
      else if (tab === 'hex') p = V.hexView(it.file);
      else p = V.stringsView(it.file);
    } catch (e) { p = Promise.reject(e); }
    p.then(function (node) { if (token === my) { paneEl.textContent = ''; paneEl.appendChild(node); } else c.dispose(); },
      function (e) { if (token === my) paneEl.textContent = 'This viewer failed safely: ' + (e && e.message || e) + '. Try the Hex tab.'; });
  }
  // Small helper for the Info tab.
  FDDetect.hexHead = function (file) {
    return file.slice(0, 32).arrayBuffer().then(function (b) { return Array.prototype.map.call(new Uint8Array(b), function (x) { return ('0' + x.toString(16)).slice(-2); }).join(' '); });
  };

  // ---- intake wiring
  var depth = 0;
  window.addEventListener('dragenter', function (e) { e.preventDefault(); depth++; dropEl.classList.add('over'); });
  window.addEventListener('dragleave', function () { depth = Math.max(0, depth - 1); if (!depth) dropEl.classList.remove('over'); });
  window.addEventListener('dragover', function (e) { e.preventDefault(); if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy'; });
  window.addEventListener('drop', function (e) {
    e.preventDefault(); depth = 0; dropEl.classList.remove('over');
    say('Reading dropped items…');
    FDIntake.fromDataTransfer(e.dataTransfer).then(function (r) { return addFiles(r.files, r.skipped); });
  });
  $('pick').onchange = function (e) { var r = FDIntake.fromFileList(e.target.files); addFiles(r.files, 0); e.target.value = ''; };
  $('pickdir').onchange = function (e) { var r = FDIntake.fromFileList(e.target.files); addFiles(r.files, 0); e.target.value = ''; };
  $('btn-files').onclick = function () { $('pick').click(); };
  $('btn-folder').onclick = function () { $('pickdir').click(); };
  $('btn-clear').onclick = function () { runCleanups(); items = []; queue.length = 0; selected = null; paneEl.textContent = ''; headEl.textContent = ''; tabsEl.textContent = ''; renderList(); say('Cleared.'); };
  window.addEventListener('paste', function (e) {
    var fs = e.clipboardData && e.clipboardData.files; if (fs && fs.length) addFiles(FDIntake.fromFileList(fs).files, 0);
  });

  window.FDApp = { addFiles: addFiles, _items: function () { return items; } };
  renderList();
})();
