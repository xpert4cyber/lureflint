/* Lureflint Crypto, Magic-Bytes, Entropy, XOR & IOC Utilities (100% offline, zero dependencies) */
(function (root) {
  'use strict';

  // --- Pure-JS SHA-256 (works over file:// and HTTP without crypto.subtle) ---
  const K256 = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);

  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
  function rotl(x, n) { return (x << n) | (x >>> (32 - n)); }

  function toBytes(input) {
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    return new TextEncoder().encode(String(input || ''));
  }

  function hexFromBytes(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, '0');
    }
    return out;
  }

  function sha256Sync(input) {
    const msg = toBytes(input);
    const len = msg.length;
    const bitLen = len * 8;
    const padLen = ((len + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(msg);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(padLen - 4, bitLen >>> 0, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let i = 0; i < padLen; i += 64) {
      for (let t = 0; t < 16; t++) w[t] = dv.getUint32(i + t * 4, false);
      for (let t = 16; t < 64; t++) {
        const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
        const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let t = 0; t < 64; t++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + K256[t] + w[t]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }
    const out = new Uint8Array(32);
    const obv = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, idx) => obv.setUint32(idx * 4, v, false));
    return hexFromBytes(out);
  }

  async function sha256Hex(input) {
    const bytes = toBytes(input);
    if (typeof crypto !== 'undefined' && crypto.subtle && crypto.subtle.digest) {
      try {
        const digest = await crypto.subtle.digest('SHA-256', bytes);
        return hexFromBytes(new Uint8Array(digest));
      } catch (_) { /* fallback below */ }
    }
    return sha256Sync(bytes);
  }

  // --- Pure-JS SHA-1 ---
  function sha1Sync(input) {
    const msg = toBytes(input);
    const len = msg.length;
    const bitLen = len * 8;
    const padLen = ((len + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(msg);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(padLen - 4, bitLen >>> 0, false);
    let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
    const w = new Uint32Array(80);
    for (let i = 0; i < padLen; i += 64) {
      for (let t = 0; t < 16; t++) w[t] = dv.getUint32(i + t * 4, false);
      for (let t = 16; t < 80; t++) w[t] = rotl(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1) >>> 0;
      let a = h0, b = h1, c = h2, d = h3, e = h4;
      for (let t = 0; t < 80; t++) {
        let f, k;
        if (t < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
        else if (t < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
        else if (t < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
        else { f = b ^ c ^ d; k = 0xca62c1d6; }
        const tmp = (rotl(a, 5) + f + e + k + w[t]) >>> 0;
        e = d; d = c; c = rotl(b, 30) >>> 0; b = a; a = tmp;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
    }
    const out = new Uint8Array(20);
    const obv = new DataView(out.buffer);
    [h0, h1, h2, h3, h4].forEach((v, idx) => obv.setUint32(idx * 4, v, false));
    return hexFromBytes(out);
  }

  // --- Pure-JS MD5 ---
  const MD5_S = [
    7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
    5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
    4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
    6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
  ];
  const MD5_K = new Uint32Array(64);
  for (let i = 0; i < 64; i++) MD5_K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;

  function md5Sync(input) {
    const msg = toBytes(input);
    const len = msg.length;
    const bitLen = len * 8;
    const padLen = ((len + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(msg);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, bitLen >>> 0, true);
    dv.setUint32(padLen - 4, Math.floor(bitLen / 0x100000000), true);
    let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    for (let i = 0; i < padLen; i += 64) {
      let A = a0, B = b0, C = c0, D = d0;
      for (let t = 0; t < 64; t++) {
        let F, g;
        if (t < 16) { F = (B & C) | (~B & D); g = t; }
        else if (t < 32) { F = (D & B) | (~D & C); g = (5 * t + 1) & 15; }
        else if (t < 48) { F = B ^ C ^ D; g = (3 * t + 5) & 15; }
        else { F = C ^ (B | ~D); g = (7 * t) & 15; }
        const word = dv.getUint32(i + g * 4, true);
        F = (F + A + MD5_K[t] + word) >>> 0;
        A = D; D = C; C = B; B = (B + rotl(F, MD5_S[t])) >>> 0;
      }
      a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
    }
    const out = new Uint8Array(16);
    const obv = new DataView(out.buffer);
    [a0, b0, c0, d0].forEach((v, idx) => obv.setUint32(idx * 4, v, true));
    return hexFromBytes(out);
  }

  // --- Magic-byte signatures (45+ container/executable/script/media types) ---
  const MAGIC_SIGS = [
    { name: 'Windows PE Executable / DLL (MZ)', ext: 'exe/dll', mime: 'application/vnd.microsoft.portable-executable', offset: 0, bytes: [0x4d, 0x5a], risk: 'critical', note: 'MZ header detected — inspect DOS stub and PE header.' },
    { name: 'ZIP / OOXML / JAR / APK Archive', ext: 'zip', mime: 'application/zip', offset: 0, bytes: [0x50, 0x4b, 0x03, 0x04], risk: 'high', note: 'ZIP local file header — frequently wraps LNK/JS/HTA/ISO or macro docs.' },
    { name: 'ZIP Archive (Empty)', ext: 'zip', mime: 'application/zip', offset: 0, bytes: [0x50, 0x4b, 0x05, 0x06], risk: 'medium' },
    { name: 'ZIP Archive (Spanned)', ext: 'zip', mime: 'application/zip', offset: 0, bytes: [0x50, 0x4b, 0x07, 0x08], risk: 'high' },
    { name: 'RAR v5 Archive', ext: 'rar', mime: 'application/vnd.rar', offset: 0, bytes: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00], risk: 'high' },
    { name: 'RAR v4 Archive', ext: 'rar', mime: 'application/vnd.rar', offset: 0, bytes: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00], risk: 'high' },
    { name: '7-Zip Archive', ext: '7z', mime: 'application/x-7z-compressed', offset: 0, bytes: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], risk: 'high' },
    { name: 'GZIP Compressed Stream', ext: 'gz', mime: 'application/gzip', offset: 0, bytes: [0x1f, 0x8b, 0x08], risk: 'medium' },
    { name: 'BZIP2 Compressed Stream', ext: 'bz2', mime: 'application/x-bzip2', offset: 0, bytes: [0x42, 0x5a, 0x68], risk: 'medium' },
    { name: 'XZ Compressed Stream', ext: 'xz', mime: 'application/x-xz', offset: 0, bytes: [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], risk: 'medium' },
    { name: 'Zstandard Compressed Frame', ext: 'zst', mime: 'application/zstd', offset: 0, bytes: [0x28, 0xb5, 0x2f, 0xfd], risk: 'medium' },
    { name: 'Microsoft Cabinet (CAB)', ext: 'cab', mime: 'application/vnd.ms-cab-compressed', offset: 0, bytes: [0x4d, 0x53, 0x43, 0x46], risk: 'high' },
    { name: 'Windows Shortcut (LNK)', ext: 'lnk', mime: 'application/x-ms-shortcut', offset: 0, bytes: [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00], risk: 'critical', note: 'ShellLink CLSID — common ClickFix/smuggling stage running PowerShell or cmd.' },
    { name: 'OLE2 / CFB (MSI / Legacy Office)', ext: 'msi/doc', mime: 'application/x-ole-storage', offset: 0, bytes: [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1], risk: 'high' },
    { name: 'ISO-9660 Disk Image (CD001 @ 0x8001)', ext: 'iso', mime: 'application/x-iso9660-image', offset: 0x8001, bytes: [0x43, 0x44, 0x30, 0x30, 0x31], risk: 'critical', note: 'ISO-9660 volume descriptor — bypasses MoTW when mounted.' },
    { name: 'ISO-9660 Disk Image (CD001 @ 0x8801)', ext: 'iso', mime: 'application/x-iso9660-image', offset: 0x8801, bytes: [0x43, 0x44, 0x30, 0x30, 0x31], risk: 'critical' },
    { name: 'ISO-9660 Disk Image (CD001 @ 0x9001)', ext: 'iso', mime: 'application/x-iso9660-image', offset: 0x9001, bytes: [0x43, 0x44, 0x30, 0x30, 0x31], risk: 'critical' },
    { name: 'Microsoft VHD Disk Image', ext: 'vhd', mime: 'application/x-virtualbox-vhd', offset: 0, bytes: [0x63, 0x6f, 0x6e, 0x65, 0x63, 0x74, 0x69, 0x78], risk: 'critical' },
    { name: 'Microsoft VHDX Disk Image', ext: 'vhdx', mime: 'application/x-vhdx', offset: 0, bytes: [0x76, 0x68, 0x64, 0x78, 0x66, 0x69, 0x6c, 0x65], risk: 'critical' },
    { name: 'Microsoft WIM Image', ext: 'wim', mime: 'application/x-ms-wim', offset: 0, bytes: [0x4d, 0x53, 0x57, 0x49, 0x4d, 0x00, 0x00, 0x00], risk: 'high' },
    { name: 'OneNote Section (.one)', ext: 'one', mime: 'application/onenote', offset: 0, bytes: [0xe4, 0x52, 0x5c, 0x7b, 0x8c, 0xd8, 0xa7, 0x4d], risk: 'high' },
    { name: 'Microsoft Compiled HTML Help (CHM)', ext: 'chm', mime: 'application/vnd.ms-htmlhelp', offset: 0, bytes: [0x49, 0x54, 0x53, 0x46], risk: 'high' },
    { name: 'PDF Document', ext: 'pdf', mime: 'application/pdf', offset: 0, bytes: [0x25, 0x50, 0x44, 0x46, 0x2d], risk: 'medium' },
    { name: 'Rich Text Format (RTF)', ext: 'rtf', mime: 'application/rtf', offset: 0, bytes: [0x7b, 0x5c, 0x72, 0x74, 0x66], risk: 'medium' },
    { name: 'ELF Binary (Linux/Unix)', ext: 'elf', mime: 'application/x-elf', offset: 0, bytes: [0x7f, 0x45, 0x4c, 0x46], risk: 'critical' },
    { name: 'Mach-O 64-bit Binary (macOS)', ext: 'macho', mime: 'application/x-mach-binary', offset: 0, bytes: [0xcf, 0xfa, 0xed, 0xfe], risk: 'critical' },
    { name: 'Mach-O 32-bit Binary (macOS)', ext: 'macho', mime: 'application/x-mach-binary', offset: 0, bytes: [0xce, 0xfa, 0xed, 0xfe], risk: 'critical' },
    { name: 'Mach-O Fat / Java Class', ext: 'bin', mime: 'application/octet-stream', offset: 0, bytes: [0xca, 0xfe, 0xba, 0xbe], risk: 'high' },
    { name: 'WebAssembly Module (WASM)', ext: 'wasm', mime: 'application/wasm', offset: 0, bytes: [0x00, 0x61, 0x73, 0x6d], risk: 'high' },
    { name: 'Android DEX Executable', ext: 'dex', mime: 'application/octet-stream', offset: 0, bytes: [0x64, 0x65, 0x78, 0x0a], risk: 'high' },
    { name: 'PNG Image', ext: 'png', mime: 'image/png', offset: 0, bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], risk: 'low' },
    { name: 'JPEG Image', ext: 'jpg', mime: 'image/jpeg', offset: 0, bytes: [0xff, 0xd8, 0xff], risk: 'low' },
    { name: 'GIF Image (89a)', ext: 'gif', mime: 'image/gif', offset: 0, bytes: [0x47, 0x49, 0x46, 0x38, 0x39, 0x61], risk: 'low' },
    { name: 'GIF Image (87a)', ext: 'gif', mime: 'image/gif', offset: 0, bytes: [0x47, 0x49, 0x46, 0x38, 0x37, 0x61], risk: 'low' },
    { name: 'BMP Image', ext: 'bmp', mime: 'image/bmp', offset: 0, bytes: [0x42, 0x4d], risk: 'low' },
    { name: 'ICO Icon', ext: 'ico', mime: 'image/x-icon', offset: 0, bytes: [0x00, 0x00, 0x01, 0x00], risk: 'low' },
    { name: 'TIFF Image (LE)', ext: 'tif', mime: 'image/tiff', offset: 0, bytes: [0x49, 0x49, 0x2a, 0x00], risk: 'low' },
    { name: 'SQLite 3 Database', ext: 'sqlite', mime: 'application/x-sqlite3', offset: 0, bytes: [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66], risk: 'medium' },
    { name: 'Windows Event Log (EVTX)', ext: 'evtx', mime: 'application/octet-stream', offset: 0, bytes: [0x45, 0x6c, 0x66, 0x46, 0x69, 0x6c, 0x65, 0x00], risk: 'low' },
    { name: 'Windows Registry Hive (regf)', ext: 'hive', mime: 'application/octet-stream', offset: 0, bytes: [0x72, 0x65, 0x67, 0x66], risk: 'medium' },
    { name: 'PCAP Capture (LE)', ext: 'pcap', mime: 'application/vnd.tcpdump.pcap', offset: 0, bytes: [0xd4, 0xc3, 0xb2, 0xa1], risk: 'low' },
    { name: 'PCAPNG Capture', ext: 'pcapng', mime: 'application/x-pcapng', offset: 0, bytes: [0x0a, 0x0d, 0x0d, 0x0a], risk: 'low' },
    { name: 'TAR Archive (ustar @ 257)', ext: 'tar', mime: 'application/x-tar', offset: 257, bytes: [0x75, 0x73, 0x74, 0x61, 0x72], risk: 'medium' },
    { name: 'UTF-16LE BOM Text', ext: 'txt', mime: 'text/plain', offset: 0, bytes: [0xff, 0xfe], risk: 'info' },
    { name: 'UTF-8 BOM Text', ext: 'txt', mime: 'text/plain', offset: 0, bytes: [0xef, 0xbb, 0xbf], risk: 'info' }
  ];

  function matchBytesAt(data, offset, sigBytes) {
    if (offset + sigBytes.length > data.length) return false;
    for (let i = 0; i < sigBytes.length; i++) {
      if (data[offset + i] !== sigBytes[i]) return false;
    }
    return true;
  }

  function detectMagic(bytes) {
    if (!bytes || bytes.length === 0) {
      return { name: 'Empty Payload', ext: 'bin', mime: 'application/octet-stream', risk: 'info', offset: 0 };
    }
    // Check explicit binary signatures first
    for (const sig of MAGIC_SIGS) {
      if (matchBytesAt(bytes, sig.offset, sig.bytes)) {
        // Refine MZ vs short ASCII "MZ..."
        if (sig.ext === 'exe/dll' && bytes.length < 64) continue;
        // Refine BM vs short ASCII
        if (sig.ext === 'bmp' && bytes.length < 14) continue;
        // Refine ZIP subtype (OOXML / JAR)
        if (sig.ext === 'zip') {
          const textHint = asciiSample(bytes, 4096);
          if (textHint.includes('word/')) return Object.assign({}, sig, { name: 'OOXML Word Document (.docx/.docm)', ext: 'docx/docm' });
          if (textHint.includes('xl/')) return Object.assign({}, sig, { name: 'OOXML Excel Workbook (.xlsx/.xlsm)', ext: 'xlsx/xlsm' });
          if (textHint.includes('META-INF/')) return Object.assign({}, sig, { name: 'Java / Android Archive (.jar/.apk)', ext: 'jar/apk' });
        }
        return sig;
      }
    }
    // Check text-based formats
    const sample = asciiSample(bytes, 512).trimStart().toLowerCase();
    if (sample.startsWith('<svg') || (sample.startsWith('<?xml') && sample.includes('<svg'))) {
      return { name: 'SVG Vector Image / XML', ext: 'svg', mime: 'image/svg+xml', risk: 'medium', offset: 0 };
    }
    if (sample.includes('<hta:application')) {
      return { name: 'HTML Application (.hta)', ext: 'hta', mime: 'application/hta', risk: 'critical', offset: 0 };
    }
    if (sample.startsWith('<!doctype html') || sample.startsWith('<html') || sample.startsWith('<script')) {
      return { name: 'HTML / Script Document', ext: 'html', mime: 'text/html', risk: 'high', offset: 0 };
    }
    if (sample.startsWith('<?xml')) {
      return { name: 'XML Document', ext: 'xml', mime: 'application/xml', risk: 'info', offset: 0 };
    }
    if (sample.startsWith('#!') || sample.includes('powershell') || sample.includes('invoke-expression') || sample.includes('wscript.shell')) {
      return { name: 'Executable Script Text (PS/VBS/JS/SH)', ext: 'txt', mime: 'text/plain', risk: 'high', offset: 0 };
    }
    if (sample.startsWith('{') || sample.startsWith('[')) {
      return { name: 'JSON / Structured Text', ext: 'json', mime: 'application/json', risk: 'info', offset: 0 };
    }
    if (printableRatio(bytes) > 0.85) {
      return { name: 'ASCII / UTF-8 Text', ext: 'txt', mime: 'text/plain', risk: 'info', offset: 0 };
    }
    if (utf16leLikely(bytes)) {
      return { name: 'UTF-16LE Wide Text (Common PowerShell -enc)', ext: 'txt', mime: 'text/plain', risk: 'medium', offset: 0 };
    }
    return { name: 'Unknown Binary / Encrypted Data', ext: 'bin', mime: 'application/octet-stream', risk: 'medium', offset: 0 };
  }

  function asciiSample(bytes, maxLen) {
    const n = Math.min(bytes.length, maxLen || 256);
    let s = '';
    for (let i = 0; i < n; i++) {
      const c = bytes[i];
      s += (c >= 9 && c <= 13) || (c >= 32 && c <= 126) ? String.fromCharCode(c) : '.';
    }
    return s;
  }

  function printableRatio(bytes) {
    if (!bytes.length) return 0;
    const n = Math.min(bytes.length, 4096);
    let ok = 0;
    for (let i = 0; i < n; i++) {
      const c = bytes[i];
      if ((c >= 32 && c <= 126) || c === 9 || c === 10 || c === 13) ok++;
    }
    return ok / n;
  }

  function utf16leLikely(bytes) {
    if (bytes.length < 10) return false;
    const n = Math.min(bytes.length, 200);
    let nulls = 0, ascii = 0;
    for (let i = 0; i < n - 1; i += 2) {
      if (bytes[i] >= 32 && bytes[i] <= 126) ascii++;
      if (bytes[i + 1] === 0) nulls++;
    }
    const pairs = Math.floor(n / 2);
    return pairs > 4 && nulls / pairs > 0.7 && ascii / pairs > 0.6;
  }

  function decodeUtf16le(bytes) {
    let s = '';
    for (let i = 0; i + 1 < bytes.length; i += 2) {
      const code = bytes[i] | (bytes[i + 1] << 8);
      if (code === 0) continue;
      s += String.fromCharCode(code);
    }
    return s;
  }

  function shannonEntropy(bytes) {
    if (!bytes || bytes.length === 0) return 0;
    const freq = new Uint32Array(256);
    for (let i = 0; i < bytes.length; i++) freq[bytes[i]]++;
    let ent = 0;
    const len = bytes.length;
    for (let i = 0; i < 256; i++) {
      if (!freq[i]) continue;
      const p = freq[i] / len;
      ent -= p * Math.log2(p);
    }
    return Math.round(ent * 1000) / 1000;
  }

  function hexDump(bytes, maxBytes) {
    const lim = Math.min(bytes.length, maxBytes || 256);
    const lines = [];
    for (let i = 0; i < lim; i += 16) {
      const off = i.toString(16).padStart(6, '0');
      let hex = '';
      let asc = '';
      for (let j = 0; j < 16; j++) {
        if (i + j < lim) {
          const b = bytes[i + j];
          hex += b.toString(16).padStart(2, '0') + ' ';
          asc += (b >= 32 && b <= 126) ? String.fromCharCode(b) : '.';
        } else {
          hex += '   ';
          asc += ' ';
        }
        if (j === 7) hex += ' ';
      }
      lines.push(off + '  ' + hex + ' |' + asc + '|');
    }
    if (bytes.length > lim) lines.push('... (' + (bytes.length - lim) + ' more bytes truncated in preview)');
    return lines.join('\n');
  }

  function base64ToBytes(b64) {
    const clean = String(b64 || '').replace(/[\s\r\n]+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    if (clean.length < 2) return new Uint8Array(0);
    const padded = clean.length % 4 ? clean + '='.repeat(4 - (clean.length % 4)) : clean;
    try {
      const bin = atob(padded);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    } catch (_) {
      return new Uint8Array(0);
    }
  }

  function bytesToBase64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function hexToBytes(hex) {
    const clean = String(hex || '').replace(/(?:0x|\\x|[^0-9a-fA-F])/g, '');
    if (clean.length < 2) return new Uint8Array(0);
    const n = Math.floor(clean.length / 2);
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  function xorBytes(bytes, keyBytes) {
    if (!keyBytes || !keyBytes.length) return bytes;
    const out = new Uint8Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) out[i] = bytes[i] ^ keyBytes[i % keyBytes.length];
    return out;
  }

  function xorBruteForce(bytes) {
    const candidates = [];
    if (!bytes || bytes.length < 4) return candidates;
    const sampleLen = Math.min(bytes.length, 4096);
    const slice = bytes.subarray(0, sampleLen);
    const kwRe = /this program cannot|powershell|mshta|wscript|http:\/\/|https:\/\/|invoke-expression|<!doctype|<html|<svg|cd001/i;

    for (let k = 1; k < 256; k++) {
      const test = new Uint8Array(slice.length);
      for (let i = 0; i < slice.length; i++) test[i] = slice[i] ^ k;
      let score = 0;
      const magic = detectMagic(test);
      if (magic.ext !== 'bin' && magic.ext !== 'txt' && magic.risk !== 'low' && magic.offset === 0) {
        if (magic.ext === 'exe/dll' && test.length >= 64 && test[0x3c] < 0x80) score += 95;
        else if (['zip', 'rar', '7z', 'cab', 'msi/doc', 'lnk', 'pdf', 'elf', 'wasm', 'one', 'chm', 'gz'].includes(magic.ext)) score += 90;
        else if (['html', 'svg', 'hta'].includes(magic.ext)) score += 78;
      }
      if (magic.ext === 'iso') score += 95;
      const ratio = printableRatio(test);
      if (ratio > 0.88) score += 50;
      else if (ratio > 0.78) score += 28;
      const asc = asciiSample(test, 512);
      if (kwRe.test(asc)) score += 45;
      if (score >= 48) {
        candidates.push({
          key: k,
          keyHex: '0x' + k.toString(16).padStart(2, '0').toUpperCase(),
          score,
          magic,
          printableRatio: Math.round(ratio * 100),
          preview: asc.slice(0, 120)
        });
      }
    }
    candidates.sort((a, b) => b.score - a.score);
    return candidates.slice(0, 6);
  }

  function decodeHtmlEntities(str) {
    return String(str || '')
      .replace(/&#x([0-9a-fA-F]+);?/g, (_, h) => {
        const cp = parseInt(h, 16);
        return cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
      })
      .replace(/&#([0-9]+);?/g, (_, d) => {
        const cp = parseInt(d, 10);
        return cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
      })
      .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
      .replace(/&#39;|&apos;/g, "'").replace(/&amp;/g, '&').replace(/&nbsp;/g, ' ');
  }

  function defang(str) {
    return String(str || '')
      .replace(/https:\/\//gi, 'hxxps://')
      .replace(/http:\/\//gi, 'hxxp://')
      .replace(/ftp:\/\//gi, 'fxp://')
      .replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, '$1.$2.$3[.]$4')
      .replace(/([a-zA-Z0-9-])\.([a-zA-Z]{2,})(?=[\/:\s"'?#)\]]|$)/g, '$1[.]$2')
      .replace(/@/g, '[@]');
  }

  function extractIOCs(text) {
    const s = String(text || '');
    const uniq = (arr) => Array.from(new Set(arr.filter(Boolean)));

    const urls = uniq((s.match(/https?:\/\/[^\s"'<>`\\)\]]{4,260}/gi) || []).map(u => u.replace(/[.,;:'"]+$/, '')));
    const ipv4 = uniq((s.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || [])
      .filter(ip => !ip.startsWith('0.0.0.') && !ip.startsWith('127.0.') && ip !== '255.255.255.255'));
    const emails = uniq(s.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,12}/g) || []);
    const domainCandidates = s.match(/\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|co|xyz|top|ru|su|cn|info|biz|click|site|online|shop|vip|live|club|me|cc|tk|ml|ga|cf|gq|zip|mov|app|dev|cloud|tech|store|link|work|pro|support|page|lol|pw|icu|sbs|cfd|lat|rest|quest)\b/gi) || [];
    const safeIgnore = new Set(['w3.org', 'schemas.microsoft.com', 'purl.org', 'creativecommons.org', 'schema.org', 'mozilla.org']);
    const domains = uniq(domainCandidates.map(d => d.toLowerCase()).filter(d => !safeIgnore.has(d) && !d.endsWith('.min.js')));
    const regKeys = uniq(s.match(/\b(?:HKCU|HKLM|HKCR|HKU|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE|HKEY_CLASSES_ROOT)\\[^\s"'<>`]+/gi) || []);
    const filePaths = uniq(s.match(/\b(?:[A-Za-z]:\\|%[A-Za-z0-9_]+%\\|\$env:[A-Za-z_]+\\)[^\s"'<>`|;]{2,180}/gi) || []);
    const sha256s = uniq(s.match(/\b[a-fA-F0-9]{64}\b/g) || []);
    const sha1s = uniq((s.match(/\b[a-fA-F0-9]{40}\b/g) || []).filter(h => !sha256s.some(x => x.includes(h))));
    const md5s = uniq((s.match(/\b[a-fA-F0-9]{32}\b/g) || []).filter(h => !sha256s.some(x => x.includes(h))));
    const lolbinList = [
      'powershell', 'pwsh', 'mshta', 'rundll32', 'regsvr32', 'certutil', 'bitsadmin',
      'curl', 'wget', 'wscript', 'cscript', 'msiexec', 'odbcconf', 'forfiles', 'pcalua',
      'cmstp', 'installutil', 'msbuild', 'hh.exe', 'wmic', 'schtasks', 'conhost', 'osascript',
      'bash', 'python', 'invoke-expression', 'iex', 'invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm',
      'downloadstring', 'frombase64string', 'net.webclient'
    ];
    const lower = s.toLowerCase();
    const lolbins = lolbinList.filter(k => new RegExp('\\b' + k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b', 'i').test(lower));

    return { urls, ipv4, domains, emails, regKeys, filePaths, sha256s, sha1s, md5s, lolbins };
  }

  function formatBytes(n) {
    if (!Number.isFinite(n) || n < 0) return '0 B';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(2) + ' MB';
  }

  function decodeBase32(str) {
    const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const clean = String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
    let bits = 0, val = 0;
    const out = [];
    for (let i = 0; i < clean.length; i++) {
      val = (val << 5) | alpha.indexOf(clean[i]);
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        out.push((val >>> bits) & 0xff);
      }
    }
    return new Uint8Array(out);
  }

  root.LureCrypto = {
    sha256Sync, sha256Hex, sha1Sync, md5Sync,
    detectMagic, shannonEntropy, printableRatio, utf16leLikely,
    decodeUtf16le, hexDump, base64ToBytes, bytesToBase64,
    hexToBytes, decodeBase32, xorBytes, xorBruteForce,
    decodeHtmlEntities, defang, extractIOCs, formatBytes, asciiSample,
    MAGIC_SIGS
  };
})(typeof window !== 'undefined' ? window : globalThis);
