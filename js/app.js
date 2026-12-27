// fdcraft — app.js (chunk 1: state + file list)
(function () {
  'use strict';
  var state = { files: [] };

  function addFiles(fileList) {
    var arr = Array.prototype.slice.call(fileList);
    var pending = arr.map(function (f) {
      var item = { file: f, result: null, el: null };
      state.files.push(item);
      return FDDetect.analyzeFile(f).then(function (res) {
        item.result = res;
        renderRow(item);
      });
    });
    Promise.all(pending).then(renderAll);
  }
