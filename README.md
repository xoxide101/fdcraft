# FileDetective

Drop any file or folder onto the page. FileDetective identifies it by its **contents** (magic bytes), warns when the extension lies, hashes it, and shows whatever it can honestly show. Everything runs in your browser: no uploads, no network, no CDN, no build step. Open `index.html` directly.

## What it does (v1)
- Drag & drop files, multiple files, folders; file/folder pickers; paste.
- ~50 signatures plus container probes (RIFF, ISO-BMFF, ZIP flavours, PE/ELF/Mach-O, PDF vs Illustrator, PSD/PSB…).
- Warnings: extension mismatch, executable disguised as a document/image, double extensions, RTLO/bidi characters, trailing dot/space, macro markers.
- Hashes: MD5, SHA-1, SHA-256, CRC32 (streamed, pure JS). Hex viewer with goto, strings extractor.
- Viewers: text/JSON/CSV, images, audio/video (browser codecs), PDF (browser's built-in viewer in a blob frame), fonts, ZIP listing with open-entry, docx/odt/pptx/xlsx/rtf text, PSD flattened composite (8-bit RGB/gray), embedded previews (ZIP thumbnails, XMP, embedded JPEG), PE/ELF header view, SQLite header.

Every preview carries an honesty badge: **Exact / Exact composite / Embedded preview / Approximate / Metadata only / Not supported**.

## Not in v1 (shown as "identified, not drawn")
CorelDRAW vector rendering, Illustrator/PSD layer rendering, CMYK/16-bit PSD, camera RAW decode, HEIC/JXL, RAR/7z listing, SQLite table browser, SHA-512. See the design plan for the optional WASM tier (libcdr, LibRaw, libheif, libjxl, libarchive); none is bundled.

## Security
CSP `default-src 'none'; connect-src 'none'; script-src 'self'`. Files are only read as bytes, never executed; SVG is shown via `<img>` only; file-derived text uses `textContent`; ZIP limits (entry count, size, compression ratio).

## Tests
- `node test/run.js` — dependency-free unit tests (hashes vs Node crypto, detection, fuzz).
- `node test/smoke.js` — browser smoke test; needs `playwright-core` on `NODE_PATH` and Microsoft Edge.

No third-party code is bundled; see `THIRD_PARTY_LICENSES.md`.
