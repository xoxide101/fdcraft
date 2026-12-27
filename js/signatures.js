// fdcraft — signatures.js
// Magic-byte signature database. Each entry: { name, category, exts, sigs }
// sigs: arrays of hex strings matched at offset 0 (or specified offsets).
(function (global) {
  'use strict';

  // Helper to build signature entries compactly.
  function sig(name, category, exts, sigs) {
    return { name: name, category: category, exts: exts, sigs: sigs };
  }

  var SIGNATURES = [
    // --- Images ---
    sig('JPEG', 'image', ['jpg', 'jpeg'], [['ffd8ff', 0]]),
    sig('PNG', 'image', ['png'], [['89504e47', 0]]),
    sig('GIF', 'image', ['gif'], [['47494638', 0]]),
    sig('BMP', 'image', ['bmp'], [['424d', 0]]),
    sig('WEBP', 'image', ['webp'], [['52494646', 0], ['57454250', 8]]),
    sig('TIFF', 'image', ['tif', 'tiff'], [['49492a00', 0], ['4d4d002a', 0]]),
    sig('SVG (binary/wrapped)', 'image', ['svg'], [['3c3f786d6c', 0], ['efbbbf3c737667', 3]]),
    sig('ICO', 'image', ['ico', 'cur'], [['00000100', 0], ['00000200', 0]]),
    sig('AVIF/HEIF', 'image', ['avif', 'heic', 'heif'], [['66747970', 4]]),
    sig('RAW (CR2)', 'image', ['cr2'], [['49492a00', 0]]),
    sig('PSD', 'image', ['psd'], [['38425053', 0]]),

    // --- Documents ---
    sig('PDF', 'document', ['pdf'], [['25504446', 0]]),
    sig('EPUB (ZIP)', 'document', ['epub'], [['504b0304', 0]]),
    sig('DOCX/XLSX/PPTX (OOXML)', 'document', ['docx', 'xlsx', 'pptx'], [['504b0304', 0]]),
    sig('ODT/ODS/ODP (OpenDocument)', 'document', ['odt', 'ods', 'odp'], [['504b0304', 0]]),
    sig('DOC (OLE2/CFB)', 'document', ['doc', 'xls', 'ppt', 'msi'], [['d0cf11e0a1b11ae1', 0]]),
    sig('RTF', 'document', ['rtf'], [['7b5c727466', 0]]),
    sig('HTML', 'document', ['html', 'htm'], [['3c21646f', 0], ['3c68746d6c20', 0], ['efbbbf3c68', 0]]),
    sig('XML', 'document', ['xml'], [['3c3f786d6c', 0], ['efbbbf3c3f', 3]]),
    sig('JSON', 'data', ['json'], [['7b', 0], ['5b', 0]]),
    sig('CSV/TSV', 'data', ['csv', 'tsv'], []),
    sig('ZIP archive', 'archive', ['zip'], [['504b0304', 0], ['504b0506', 0]]),
    sig('JAR/APK (ZIP)', 'archive', ['jar', 'apk'], [['504b0304', 0]]),
    sig('7-Zip', 'archive', ['7z'], [['377abcaf271c', 0]]),
    sig('RAR', 'archive', ['rar'], [['52617221', 0]]),
    sig('GZip', 'archive', ['gz'], [['1f8b', 0]]),
    sig('BZip2', 'archive', ['bz2'], [['425a68', 0]]),
    sig('XZ', 'archive', ['xz'], [['fd377a585a00', 0]]),
    sig('TAR', 'archive', ['tar'], [['', -1]]), // special: checked via ustar at offset 257
    sig('Discourse/ISO', 'archive', ['iso', 'img'], [['', -1]]),

    // --- Audio ---
    sig('MP3 (ID3)', 'audio', ['mp3'], [['494433', 0]]),
    sig('MP3 (frame sync)', 'audio', ['mp3'], [['fffb', 0], ['fff3', 0], ['fff2', 0]]),
    sig('FLAC', 'audio', ['flac'], [['664c6143', 0]]),
    sig('OGG', 'audio', ['ogg', 'oga', 'opus', 'ogv'], [['4f676753', 0]]),
    sig('WAV (RIFF)', 'audio', ['wav'], [['52494646', 0]]),
    sig('AIFF', 'audio', ['aif', 'aiff'], [['464f524d', 0]]),
    sig('MIDI', 'audio', ['mid', 'midi'], [['4d546864', 0]]),
    sig('AAC (ADTS)', 'audio', ['aac'], [['fff1', 0], ['fff9', 0]]),
    sig('M4A/MP4 container', 'audio', ['m4a', 'm4b', 'mp4', 'm4v', 'mov', '3gp'], [['66747970', 4]]),

    // --- Video ---
    sig('Matroska/WebM', 'video', ['mkv', 'webm', 'mka'], [['1a45dfa3', 0]]),
    sig('AVI', 'video', ['avi'], [['52494646', 0]]),

    // --- Fonts ---
    sig('TrueType', 'font', ['ttf'], [['00010000', 0]]),
    sig('OpenType', 'font', ['otf'], [['4f54544f', 0]]),
    sig('WOFF', 'font', ['woff'], [['774f4632', 0]]),
    sig('WOFF2', 'font', ['woff2'], [['774f4633', 0]]),

    // --- Executables / binaries ---
    sig('ELF', 'executable', ['elf', 'so'], [['7f454c46', 0]]),
    sig('PE/MZ (EXE/DLL)', 'executable', ['exe', 'dll', 'sys'], [['4d5a9000', 0]]),
    sig('Mach-O', 'executable', ['macho', 'dylib'], [['feedface', 0], ['feedfacf', 0], ['cffaedfe', 0]]),

    // --- Disk / VM images ---
    sig('QCOW', 'diskimage', ['qcow', 'qcow2'], [['514649fb', 0]]),
    sig('VMDK', 'diskimage', ['vmdk'], [['55aaad56', 0]]),
    sig('VHD', 'diskimage', ['vhd'], [['636f6e6974646976', 0]]),

    // --- GPS/data misc ---
    sig('GPX', 'data', ['gpx'], [['', -1]]),
    sig('KML', 'data', ['kml'], [['', -1]]),
    sig('ICQ/ICS calendar', 'data', ['ics'], [['', -1]]),
    sig('vCard', 'data', ['vcf'], [['', -1]]),
    sig('SQLite', 'data', ['sqlite', 'db'], [['53514c69746520666f726d6174', 0]])
  ];

  // Extension → category/name hints (fallback when no signature matches)
  var EXT_HINTS = {
    txt: { name: 'Plain text', category: 'text' },
    md: { name: 'Markdown', category: 'text' },
    log: { name: 'Log file', category: 'text' },
    php: { name: 'PHP source', category: 'code' },
    js: { name: 'JavaScript', category: 'code' },
    css: { name: 'CSS', category: 'code' },
    json: { name: 'JSON', category: 'data' },
    xml: { name: 'XML', category: 'data' },
    yml: { name: 'YAML', category: 'data' },
    yaml: { name: 'YAML', category: 'data' },
    ini: { name: 'INI/config', category: 'data' },
    conf: { name: 'Config file', category: 'data' },
    sh: { name: 'Shell script', category: 'code' },
    ps1: { name: 'PowerShell script', category: 'code' },
    bat: { name: 'Batch script', category: 'code' },
    py: { name: 'Python source', category: 'code' },
    c: { name: 'C source', category: 'code' },
    h: { name: 'Header source', category: 'code' },
    java: { name: 'Java source', category: 'code' },
    sql: { name: 'SQL', category: 'data' },
    xlsx: { name: 'Excel (OOXML)', category: 'document' },
    docx: { name: 'Word (OOXML)', category: 'document' },
    pub: { name: 'Microsoft Publisher', category: 'document' },
    vsd: { name: 'Visio drawing', category: 'document' },
    iso: { name: 'ISO disk image', category: 'diskimage' },
    bin: { name: 'Binary', category: 'binary' },
    dat: { name: 'Data', category: 'binary' },
    nfo: { name: 'NFO text', category: 'text' },
    sfv: { name: 'SFV checksum', category: 'text' },
    sfv: { name: 'SFV checksum', category: 'text' },
    m3u: { name: 'Playlist', category: 'text' },
    m3u8: { name: 'Playlist (HLS)', category: 'text' },
    plist: { name: 'Property list', category: 'data' },
    dmg: { name: 'Apple disk image', category: 'diskimage' }
  };

  global.FDSignatures = { SIGNATURES: SIGNATURES, EXT_HINTS: EXT_HINTS };
})(window);
