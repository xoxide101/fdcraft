// fdcraft — signatures.js
// Data-only magic-byte table + extension hints. Used by detect.js.
// Entry: [id, name, category, mime, [exts], offset, hex]
(function (global) {
  'use strict';

  var SIGNATURES = [
    ['png', 'PNG image', 'image', 'image/png', ['png'], 0, '89504e470d0a1a0a'],
    ['jpeg', 'JPEG image', 'image', 'image/jpeg', ['jpg', 'jpeg', 'jpe', 'jfif'], 0, 'ffd8ff'],
    ['gif', 'GIF image', 'image', 'image/gif', ['gif'], 0, '47494638'],
    ['psd', 'Adobe Photoshop (PSD)', 'design', 'image/vnd.adobe.photoshop', ['psd', 'psb'], 0, '38425053'],
    ['jxl', 'JPEG XL', 'image', 'image/jxl', ['jxl'], 0, 'ff0a'],
    ['jxl2', 'JPEG XL', 'image', 'image/jxl', ['jxl'], 0, '0000000c4a584c200d0a870a'],
    ['pdf', 'PDF document', 'document', 'application/pdf', ['pdf'], 0, '25504446'],
    ['eps-dos', 'EPS (DOS binary header)', 'design', 'application/postscript', ['eps'], 0, 'c5d0d3c6'],
    ['rtf', 'Rich Text Format', 'document', 'application/rtf', ['rtf'], 0, '7b5c72746631'],
    ['ole2', 'OLE2 compound file', 'document', 'application/x-cfb', ['doc', 'xls', 'ppt', 'msg', 'pub', 'vsd', 'msi'], 0, 'd0cf11e0a1b11ae1'],
    ['sqlite', 'SQLite database', 'database', 'application/vnd.sqlite3', ['sqlite', 'sqlite3', 'db'], 0, '53514c69746520666f726d6174203300'],
    ['7z', '7-Zip archive', 'archive', 'application/x-7z-compressed', ['7z'], 0, '377abcaf271c'],
    ['rar', 'RAR archive', 'archive', 'application/vnd.rar', ['rar'], 0, '526172211a07'],
    ['gz', 'GZip archive', 'archive', 'application/gzip', ['gz', 'tgz'], 0, '1f8b08'],
    ['bz2', 'BZip2 archive', 'archive', 'application/x-bzip2', ['bz2'], 0, '425a68'],
    ['xz', 'XZ archive', 'archive', 'application/x-xz', ['xz'], 0, 'fd377a585a00'],
    ['zst', 'Zstandard archive', 'archive', 'application/zstd', ['zst'], 0, '28b52ffd'],
    ['cab', 'Microsoft Cabinet', 'archive', 'application/vnd.ms-cab-compressed', ['cab'], 0, '4d534346'],
    ['flac', 'FLAC audio', 'audio', 'audio/flac', ['flac'], 0, '664c6143'],
    ['ogg', 'Ogg container', 'audio', 'audio/ogg', ['ogg', 'oga', 'opus', 'ogv'], 0, '4f676753'],
    ['mp3id3', 'MP3 audio (ID3)', 'audio', 'audio/mpeg', ['mp3'], 0, '494433'],
    ['midi', 'MIDI', 'audio', 'audio/midi', ['mid', 'midi'], 0, '4d546864'],
    ['aiff', 'AIFF audio', 'audio', 'audio/aiff', ['aif', 'aiff'], 0, '464f524d'],
    ['mkv', 'Matroska / WebM', 'video', 'video/x-matroska', ['mkv', 'webm', 'mka'], 0, '1a45dfa3'],
    ['flv', 'Flash video', 'video', 'video/x-flv', ['flv'], 0, '464c5601'],
    ['asf', 'ASF (WMV/WMA)', 'video', 'video/x-ms-asf', ['wmv', 'wma', 'asf'], 0, '3026b2758e66cf11'],
    ['ttf', 'TrueType font', 'font', 'font/ttf', ['ttf'], 0, '0001000000'],
    ['ttf2', 'TrueType font', 'font', 'font/ttf', ['ttf'], 0, '74727565'],
    ['otf', 'OpenType font', 'font', 'font/otf', ['otf'], 0, '4f54544f'],
    ['ttc', 'Font collection', 'font', 'font/collection', ['ttc'], 0, '74746366'],
    ['woff', 'WOFF font', 'font', 'font/woff', ['woff'], 0, '774f4646'],
    ['woff2', 'WOFF2 font', 'font', 'font/woff2', ['woff2'], 0, '774f4632'],
    ['elf', 'ELF executable', 'executable', 'application/x-elf', ['elf', 'so', 'o', 'bin'], 0, '7f454c46'],
    ['macho32', 'Mach-O executable', 'executable', 'application/x-mach-binary', ['dylib', 'o'], 0, 'feedface'],
    ['macho64', 'Mach-O executable', 'executable', 'application/x-mach-binary', ['dylib', 'o'], 0, 'feedfacf'],
    ['macho32r', 'Mach-O executable', 'executable', 'application/x-mach-binary', ['dylib', 'o'], 0, 'cefaedfe'],
    ['macho64r', 'Mach-O executable', 'executable', 'application/x-mach-binary', ['dylib', 'o'], 0, 'cffaedfe'],
    ['wasm', 'WebAssembly module', 'executable', 'application/wasm', ['wasm'], 0, '0061736d'],
    ['lnk', 'Windows shortcut (LNK)', 'data', 'application/x-ms-shortcut', ['lnk'], 0, '4c0000000114020000000000c000000000000046'],
    ['pcap', 'PCAP capture', 'data', 'application/vnd.tcpdump.pcap', ['pcap'], 0, 'd4c3b2a1'],
    ['dwg', 'AutoCAD drawing (DWG)', 'design', 'image/vnd.dwg', ['dwg'], 0, '41433130'],
    ['icns', 'Apple icon (ICNS)', 'image', 'image/icns', ['icns'], 0, '69636e73'],
    ['dds', 'DirectDraw Surface', 'image', 'image/vnd.ms-dds', ['dds'], 0, '44445320'],
    ['exr', 'OpenEXR image', 'image', 'image/x-exr', ['exr'], 0, '762f3101'],
    ['qcow', 'QCOW disk image', 'diskimage', 'application/x-qemu-disk', ['qcow', 'qcow2'], 0, '514649fb'],
    ['vhd', 'VHD disk image', 'diskimage', 'application/x-vhd', ['vhd'], 0, '636f6e6563746978']
  ];

  // Extension -> [name, category] hint for formats without a usable signature.
  var EXT_HINTS = {
    txt: ['Plain text', 'text'], md: ['Markdown', 'text'], log: ['Log file', 'text'],
    nfo: ['NFO text', 'text'], csv: ['CSV', 'data'], tsv: ['TSV', 'data'],
    json: ['JSON', 'data'], xml: ['XML', 'data'], yml: ['YAML', 'data'], yaml: ['YAML', 'data'],
    ini: ['INI config', 'data'], conf: ['Config file', 'data'], toml: ['TOML', 'data'],
    sql: ['SQL', 'code'], html: ['HTML', 'code'], htm: ['HTML', 'code'], svg: ['SVG image', 'image'],
    css: ['CSS', 'code'], js: ['JavaScript', 'code'], mjs: ['JavaScript', 'code'], ts: ['TypeScript', 'code'],
    php: ['PHP source', 'code'], py: ['Python source', 'code'], c: ['C source', 'code'],
    h: ['C header', 'code'], cpp: ['C++ source', 'code'], java: ['Java source', 'code'],
    cs: ['C# source', 'code'], go: ['Go source', 'code'], rs: ['Rust source', 'code'],
    sh: ['Shell script', 'code'], ps1: ['PowerShell script', 'code'], bat: ['Batch script', 'code'],
    cmd: ['Batch script', 'code'], vbs: ['VBScript', 'code'], reg: ['Registry file', 'text'],
    m3u: ['Playlist', 'text'], m3u8: ['Playlist (HLS)', 'text'], ics: ['iCalendar', 'data'],
    vcf: ['vCard', 'data'], gpx: ['GPX track', 'data'], kml: ['KML', 'data'], plist: ['Property list', 'data'],
    eml: ['E-mail message', 'text'], pem: ['PEM certificate/key', 'text'], srt: ['Subtitles', 'text'],
    cdr: ['CorelDRAW drawing', 'design'], cdt: ['CorelDRAW template', 'design'], cmx: ['Corel CMX', 'design'],
    ai: ['Adobe Illustrator', 'design'], eps: ['Encapsulated PostScript', 'design'],
    indd: ['Adobe InDesign', 'design'], xd: ['Adobe XD', 'design'], sketch: ['Sketch', 'design'],
    fig: ['Figma', 'design'], dxf: ['AutoCAD DXF', 'design'], dwg: ['AutoCAD DWG', 'design'],
    psd: ['Adobe Photoshop', 'design'], psb: ['Adobe Photoshop (large)', 'design'],
    raw: ['Camera RAW', 'image'], cr2: ['Canon RAW', 'image'], cr3: ['Canon RAW', 'image'],
    nef: ['Nikon RAW', 'image'], arw: ['Sony RAW', 'image'], dng: ['Adobe DNG', 'image'],
    orf: ['Olympus RAW', 'image'], rw2: ['Panasonic RAW', 'image'], raf: ['Fuji RAW', 'image'],
    pub: ['Microsoft Publisher', 'document'], vsd: ['Visio drawing', 'document'],
    iso: ['ISO disk image', 'diskimage'], dmg: ['Apple disk image', 'diskimage'],
    bin: ['Binary data', 'binary'], dat: ['Binary data', 'binary'],
    exe: ['Windows executable', 'executable'], dll: ['Windows library', 'executable'],
    msi: ['Windows installer', 'executable'], scr: ['Screensaver (executable)', 'executable'],
    apk: ['Android package', 'archive'], jar: ['Java archive', 'archive']
  };

  global.FDSignatures = { SIGNATURES: SIGNATURES, EXT_HINTS: EXT_HINTS };
  if (typeof module !== 'undefined' && module.exports) module.exports = global.FDSignatures;
})(typeof window !== 'undefined' ? window : globalThis);
