// fdcraft — intake.js
// Drag & drop (files, multiple files, folders), picker and paste -> File objects.
(function (global) {
  'use strict';

  var MAX_ENTRIES = 50000, MAX_DEPTH = 32;

  function readAllEntries(reader) {
    // readEntries returns batches (~100 in Chrome); loop until empty.
    return new Promise(function (resolve, reject) {
      var all = [];
      (function next() {
        reader.readEntries(function (batch) {
          if (!batch.length) return resolve(all);
          all = all.concat(batch.slice ? batch : Array.prototype.slice.call(batch)); next();
        }, reject);
      })();
    });
  }

  function walk(entry, path, depth, state) {
    if (state.count >= MAX_ENTRIES) { state.skipped++; return Promise.resolve(); }
    if (entry.isFile) {
      return new Promise(function (res) {
        entry.file(function (f) {
          state.count++; state.files.push({ file: f, path: path + f.name }); res();
        }, function () { state.skipped++; res(); });
      });
    }
    if (entry.isDirectory) {
      if (depth >= MAX_DEPTH) { state.skipped++; return Promise.resolve(); }
      return readAllEntries(entry.createReader()).then(function (kids) {
        return kids.reduce(function (p, k) { return p.then(function () { return walk(k, path + entry.name + '/', depth + 1, state); }); }, Promise.resolve());
      }, function () { state.skipped++; });
    }
    return Promise.resolve();
  }

  // Resolve a drop event's DataTransfer into [{file, path}] plus a skipped count.
  function fromDataTransfer(dt) {
    var state = { files: [], count: 0, skipped: 0 };
    var items = dt.items ? Array.prototype.slice.call(dt.items) : [];
    var hasEntries = items.length && typeof items[0].webkitGetAsEntry === 'function';
    if (!hasEntries) {
      Array.prototype.forEach.call(dt.files || [], function (f) {
        if (state.count >= MAX_ENTRIES) { state.skipped++; return; }
        state.count++; state.files.push({ file: f, path: f.name });
      });
      return Promise.resolve(state);
    }
    // webkitGetAsEntry must be called synchronously during the event.
    var entries = items.filter(function (i) { return i.kind === 'file'; }).map(function (i) { return { entry: i.webkitGetAsEntry(), file: i.getAsFile() }; });
    return entries.reduce(function (p, e) {
      return p.then(function () {
        if (e.entry) return walk(e.entry, '', 0, state);
        if (e.file) {
          if (state.count >= MAX_ENTRIES) { state.skipped++; return; }
          state.count++; state.files.push({ file: e.file, path: e.file.name });
        }
      });
    }, Promise.resolve()).then(function () { return state; });
  }

  function fromFileList(list) {
    var all = Array.prototype.slice.call(list, 0, MAX_ENTRIES);
    var files = all.map(function (f) { return { file: f, path: f.webkitRelativePath || f.name }; });
    return { files: files, skipped: list.length - all.length };
  }

  global.FDIntake = { fromDataTransfer: fromDataTransfer, fromFileList: fromFileList };
  if (typeof module !== 'undefined' && module.exports) module.exports = global.FDIntake;
})(typeof window !== 'undefined' ? window : globalThis);
