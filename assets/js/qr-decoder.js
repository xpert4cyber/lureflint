/* Lureflint Local Pure-JS QR Code Decoder & Pure-Math SVG Vector QR Rasterizer
 * Zero CDN dependencies, zero untrusted SVG DOM rendering.
 * Supports QR Versions 1-10, EC Levels L/M/Q/H, Reed-Solomon GF(256), Numeric/Alphanumeric/Byte modes.
 */
(function (root) {
  'use strict';

  // --- GF(256) with primitive polynomial 0x11d ---
  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  (function initGF() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
  })();

  const gfMul = (a, b) => (a === 0 || b === 0) ? 0 : EXP[LOG[a] + LOG[b]];
  const gfDiv = (a, b) => (a === 0 ? 0 : EXP[(LOG[a] + 255 - LOG[b]) % 255]);
  const gfPow = (a, n) => (a === 0 ? 0 : EXP[(LOG[a] * n) % 255]);
  const gfInv = (a) => EXP[255 - LOG[a]];

  function polyEval(poly, x) {
    let y = poly[0];
    for (let i = 1; i < poly.length; i++) y = gfMul(y, x) ^ poly[i];
    return y;
  }

  function polyMul(p, q) {
    const r = new Uint8Array(p.length + q.length - 1);
    for (let i = 0; i < p.length; i++)
      for (let j = 0; j < q.length; j++)
        r[i + j] ^= gfMul(p[i], q[j]);
    return r;
  }

  function polyScale(p, s) {
    const r = new Uint8Array(p.length);
    for (let i = 0; i < p.length; i++) r[i] = gfMul(p[i], s);
    return r;
  }

  function polyAdd(p, q) {
    const r = new Uint8Array(Math.max(p.length, q.length));
    for (let i = 0; i < p.length; i++) r[r.length - p.length + i] ^= p[i];
    for (let i = 0; i < q.length; i++) r[r.length - q.length + i] ^= q[i];
    return r;
  }

  function rsDecode(codeword, nsym) {
    const msg = Uint8Array.from(codeword);
    const synd = new Uint8Array(nsym);
    let hasErr = false;
    for (let i = 0; i < nsym; i++) {
      synd[i] = polyEval(msg, EXP[i]);
      if (synd[i] !== 0) hasErr = true;
    }
    if (!hasErr) return msg.slice(0, msg.length - nsym);

    // Berlekamp-Massey for error locator polynomial
    let errLoc = new Uint8Array([1]);
    let oldLoc = new Uint8Array([1]);
    for (let i = 0; i < nsym; i++) {
      let delta = synd[i];
      for (let j = 1; j < errLoc.length; j++) {
        delta ^= gfMul(errLoc[errLoc.length - 1 - j], synd[i - j]);
      }
      oldLoc = new Uint8Array([...oldLoc, 0]);
      if (delta !== 0) {
        if (oldLoc.length > errLoc.length) {
          const newLoc = polyScale(oldLoc, delta);
          oldLoc = polyScale(errLoc, gfInv(delta));
          errLoc = newLoc;
        }
        errLoc = polyAdd(errLoc, polyScale(oldLoc, delta));
      }
    }
    const errs = errLoc.length - 1;
    if (errs * 2 > nsym) return null;

    // Chien search
    const errPos = [];
    for (let i = 0; i < msg.length; i++) {
      if (polyEval(errLoc, EXP[i]) === 0) {
        errPos.push(msg.length - 1 - i);
      }
    }
    if (errPos.length !== errs) return null;

    // Forney algorithm
    const sRev = Uint8Array.from(synd).reverse();
    let omega = polyMul(sRev, errLoc);
    omega = omega.slice(omega.length - nsym);
    const n = msg.length;
    for (let idx = 0; idx < errPos.length; idx++) {
      const pos = errPos[idx];
      const Xinv = EXP[255 - (n - 1 - pos)];
      const X = EXP[(n - 1 - pos) % 255];
      let denom = 1;
      for (let j = 0; j < errPos.length; j++) {
        if (j === idx) continue;
        const Xj = EXP[(n - 1 - errPos[j]) % 255];
        denom = gfMul(denom, 1 ^ gfMul(Xinv, Xj));
      }
      if (denom === 0) return null;
      const num = polyEval(omega, Xinv);
      // With QR fcr=0, e = -omega(X^-1) / denom (using formal derivative equivalent)
      let y = 0;
      for (let i = 0; i < nsym; i++) {
        y ^= gfMul(synd[i], gfPow(Xinv, i));
      }
      void y;
      msg[pos] ^= gfMul(gfMul(X, num), gfInv(denom));
    }
    // Verify syndromes are zero after correction
    for (let i = 0; i < nsym; i++) {
      if (polyEval(msg, EXP[i]) !== 0) {
        // Fallback: retry exact derivative formula
        return rsDecodeExact(codeword, nsym, errLoc, errPos, synd);
      }
    }
    return msg.slice(0, msg.length - nsym);
  }

  function rsDecodeExact(codeword, nsym, errLoc, errPos, synd) {
    const msg = Uint8Array.from(codeword);
    const n = msg.length;
    // Formal derivative of errLoc (in char 2, odd degree terms shift down)
    const locRev = Uint8Array.from(errLoc).reverse(); // ascending power c0 + c1*x + ...
    const syndFull = new Uint8Array(nsym);
    for (let i = 0; i < nsym; i++) syndFull[i] = synd[i];
    // Compute error evaluator Omega(x) = S(x)*Lambda(x) mod x^nsym (ascending)
    const omegaAsc = new Uint8Array(nsym);
    for (let i = 0; i < nsym; i++) {
      for (let j = 0; j < locRev.length; j++) {
        if (i + j < nsym) omegaAsc[i + j] ^= gfMul(syndFull[i], locRev[j]);
      }
    }
    for (const pos of errPos) {
      const k = n - 1 - pos;
      const xInv = EXP[(255 - (k % 255)) % 255];
      let num = 0;
      for (let i = 0; i < omegaAsc.length; i++) num ^= gfMul(omegaAsc[i], gfPow(xInv, i));
      // Lambda'(xInv) in GF(2^8): sum of c_j * xInv^(j-1) for odd j
      let den = 0;
      for (let j = 1; j < locRev.length; j += 2) den ^= gfMul(locRev[j], gfPow(xInv, j - 1));
      if (den === 0) return null;
      const mag = gfMul(EXP[k % 255], gfDiv(num, den));
      msg[pos] ^= mag;
    }
    for (let i = 0; i < nsym; i++) {
      if (polyEval(msg, EXP[i]) !== 0) return null;
    }
    return msg.slice(0, msg.length - nsym);
  }

  // --- QR Spec Tables (Versions 1..10) ---
  // EC codewords per block + blocks: [ecPerBlock, g1Blocks, g1DataCW, g2Blocks, g2DataCW]
  const EC_TABLE = {
    1:  { L:[7,1,19,0,0],   M:[10,1,16,0,0],  Q:[13,1,13,0,0],  H:[17,1,9,0,0] },
    2:  { L:[10,1,34,0,0],  M:[16,1,28,0,0],  Q:[22,1,22,0,0],  H:[28,1,16,0,0] },
    3:  { L:[15,1,55,0,0],  M:[26,1,44,0,0],  Q:[18,2,17,0,0],  H:[22,2,13,0,0] },
    4:  { L:[20,1,80,0,0],  M:[18,2,32,0,0],  Q:[26,2,24,0,0],  H:[16,4,9,0,0] },
    5:  { L:[26,1,108,0,0], M:[24,2,43,0,0],  Q:[18,2,15,2,16], H:[22,2,11,2,12] },
    6:  { L:[18,2,68,0,0],  M:[16,4,27,0,0],  Q:[24,4,19,0,0],  H:[28,4,15,0,0] },
    7:  { L:[20,2,78,0,0],  M:[18,4,31,0,0],  Q:[18,2,14,4,15], H:[26,4,13,1,14] },
    8:  { L:[24,2,97,0,0],  M:[22,2,38,2,39], Q:[22,4,18,2,19], H:[26,4,14,2,15] },
    9:  { L:[30,2,116,0,0], M:[22,3,36,2,37], Q:[20,4,16,4,17], H:[24,4,12,4,13] },
    10: { L:[18,2,68,2,69], M:[26,4,43,1,44], Q:[24,6,19,2,20], H:[28,6,15,2,16] }
  };

  const ALIGN_POS = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30],
    6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]
  };

  const FORMAT_INFOS = [];
  const FORMAT_EC_MAP = { 1: 'L', 0: 'M', 3: 'Q', 2: 'H' };
  (function initFormat() {
    for (let d = 0; d < 32; d++) {
      let v = d << 10;
      for (let i = 4; i >= 0; i--) {
        if ((v >> (i + 10)) & 1) v ^= (0x537 << i);
      }
      const bits = ((d << 10) | v) ^ 0x5412;
      FORMAT_INFOS.push({ bits, ec: FORMAT_EC_MAP[d >> 3], mask: d & 7 });
    }
  })();

  function popcount(x) {
    let c = 0;
    while (x) { x &= x - 1; c++; }
    return c;
  }

  function decodeFormat(matrix, size) {
    let b1 = 0;
    for (let i = 0; i <= 5; i++) b1 = (b1 << 1) | matrix[8][i];
    b1 = (b1 << 1) | matrix[8][7];
    b1 = (b1 << 1) | matrix[8][8];
    b1 = (b1 << 1) | matrix[7][8];
    for (let i = 5; i >= 0; i--) b1 = (b1 << 1) | matrix[i][8];

    let b2 = 0;
    for (let i = size - 1; i >= size - 7; i--) b2 = (b2 << 1) | matrix[i][8];
    for (let i = size - 8; i < size; i++) b2 = (b2 << 1) | matrix[8][i];

    let best = null, bestDist = 99;
    for (const fi of FORMAT_INFOS) {
      const d = Math.min(popcount(fi.bits ^ b1), popcount(fi.bits ^ b2));
      if (d < bestDist) { bestDist = d; best = fi; }
    }
    return bestDist <= 3 ? best : null;
  }

  function maskFn(mask, r, c) {
    switch (mask) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
      case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
      case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
      default: return false;
    }
  }

  function buildFuncMask(version, size) {
    const f = Array.from({ length: size }, () => new Uint8Array(size));
    const mark = (r, c, h, w) => {
      for (let dr = 0; dr < h; dr++)
        for (let dc = 0; dc < w; dc++)
          if (r + dr >= 0 && r + dr < size && c + dc >= 0 && c + dc < size) f[r + dr][c + dc] = 1;
    };
    mark(0, 0, 9, 9);
    mark(0, size - 8, 9, 8);
    mark(size - 8, 0, 8, 9);
    for (let i = 0; i < size; i++) { f[6][i] = 1; f[i][6] = 1; }
    const pos = ALIGN_POS[version] || [];
    for (const r of pos) {
      for (const c of pos) {
        if ((r <= 8 && c <= 8) || (r <= 8 && c >= size - 9) || (r >= size - 9 && c <= 8)) continue;
        mark(r - 2, c - 2, 5, 5);
      }
    }
    if (version >= 7) {
      mark(0, size - 11, 6, 3);
      mark(size - 11, 0, 3, 6);
    }
    return f;
  }

  function decodeMatrix(matrix) {
    const size = matrix.length;
    if (size < 21 || (size - 17) % 4 !== 0) return null;
    const version = (size - 17) / 4;
    if (version < 1 || version > 10) return null;
    const fmt = decodeFormat(matrix, size);
    if (!fmt) return null;
    const spec = EC_TABLE[version][fmt.ec];
    if (!spec) return null;
    const [ecPerBlock, g1B, g1D, g2B, g2D] = spec;
    const fmask = buildFuncMask(version, size);

    const bits = [];
    let dir = -1;
    for (let col = size - 1; col > 0; col -= 2) {
      if (col === 6) col--;
      for (let i = 0; i < size; i++) {
        const r = dir === -1 ? size - 1 - i : i;
        for (let dx = 0; dx < 2; dx++) {
          const c = col - dx;
          if (!fmask[r][c]) {
            const bit = matrix[r][c] ^ (maskFn(fmt.mask, r, c) ? 1 : 0);
            bits.push(bit);
          }
        }
      }
      dir = -dir;
    }

    const totalCW = Math.floor(bits.length / 8);
    const codewords = new Uint8Array(totalCW);
    for (let i = 0; i < totalCW; i++) {
      let b = 0;
      for (let j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j];
      codewords[i] = b;
    }

    const totalBlocks = g1B + g2B;
    const blocks = [];
    for (let i = 0; i < totalBlocks; i++) {
      const dlen = i < g1B ? g1D : g2D;
      blocks.push({ data: new Uint8Array(dlen), ec: new Uint8Array(ecPerBlock) });
    }
    let idx = 0;
    const maxData = Math.max(g1D, g2D);
    for (let i = 0; i < maxData; i++) {
      for (let b = 0; b < totalBlocks; b++) {
        if (i < blocks[b].data.length && idx < codewords.length) blocks[b].data[i] = codewords[idx++];
      }
    }
    for (let i = 0; i < ecPerBlock; i++) {
      for (let b = 0; b < totalBlocks; b++) {
        if (idx < codewords.length) blocks[b].ec[i] = codewords[idx++];
      }
    }

    const dataStream = [];
    for (const blk of blocks) {
      const cw = new Uint8Array(blk.data.length + blk.ec.length);
      cw.set(blk.data, 0);
      cw.set(blk.ec, blk.data.length);
      const corrected = rsDecode(cw, ecPerBlock);
      if (!corrected) return null;
      for (let i = 0; i < corrected.length; i++) dataStream.push(corrected[i]);
    }

    // Parse data bitstream
    const bitStr = [];
    for (const byte of dataStream) {
      for (let b = 7; b >= 0; b--) bitStr.push((byte >> b) & 1);
    }
    let pos = 0;
    const read = (n) => {
      let v = 0;
      for (let i = 0; i < n; i++) {
        if (pos >= bitStr.length) return v;
        v = (v << 1) | bitStr[pos++];
      }
      return v;
    };

    const ALPHA = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';
    let outBytes = [];
    while (pos + 4 <= bitStr.length) {
      const mode = read(4);
      if (mode === 0) break;
      if (mode === 4) { // Byte mode
        const ccLen = version <= 9 ? 8 : 16;
        const count = read(ccLen);
        for (let i = 0; i < count; i++) outBytes.push(read(8));
      } else if (mode === 2) { // Alphanumeric mode
        const ccLen = version <= 9 ? 9 : 11;
        const count = read(ccLen);
        for (let i = 0; i < Math.floor(count / 2); i++) {
          const v = read(11);
          outBytes.push(ALPHA.charCodeAt(Math.floor(v / 45)));
          outBytes.push(ALPHA.charCodeAt(v % 45));
        }
        if (count % 2 === 1) outBytes.push(ALPHA.charCodeAt(read(6)));
      } else if (mode === 1) { // Numeric mode
        const ccLen = version <= 9 ? 10 : 12;
        const count = read(ccLen);
        let s = '';
        for (let i = 0; i < Math.floor(count / 3); i++) s += String(read(10)).padStart(3, '0');
        if (count % 3 === 2) s += String(read(7)).padStart(2, '0');
        else if (count % 3 === 1) s += String(read(4));
        for (let i = 0; i < s.length; i++) outBytes.push(s.charCodeAt(i));
      } else if (mode === 7) { // ECI
        const first = read(8);
        if ((first & 0xc0) === 0x80) read(8);
        else if ((first & 0xe0) === 0xc0) read(16);
      } else {
        break;
      }
    }
    if (!outBytes.length) return null;
    try {
      const text = new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(outBytes));
      return { text, version, ecLevel: fmt.ec, mask: fmt.mask, size };
    } catch (_) {
      return null;
    }
  }

  // --- Bitmap finder-pattern locator & grid sampler ---
  function findFinderCenters(bin, w, h) {
    const candidates = [];
    for (let y = 0; y < h; y++) {
      const runs = [];
      let cur = bin[y * w];
      let len = 1;
      for (let x = 1; x < w; x++) {
        const v = bin[y * w + x];
        if (v === cur) len++;
        else { runs.push({ v: cur, l: len, end: x }); cur = v; len = 1; }
      }
      runs.push({ v: cur, l: len, end: w });
      for (let i = 0; i + 4 < runs.length; i++) {
        if (runs[i].v === 1 && runs[i+1].v === 0 && runs[i+2].v === 1 && runs[i+3].v === 0 && runs[i+4].v === 1) {
          const total = runs[i].l + runs[i+1].l + runs[i+2].l + runs[i+3].l + runs[i+4].l;
          if (total < 7) continue;
          const m = total / 7;
          const tol = m * 0.6;
          if (
            Math.abs(runs[i].l - m) < tol &&
            Math.abs(runs[i+1].l - m) < tol &&
            Math.abs(runs[i+2].l - 3 * m) < 3 * tol * 0.6 &&
            Math.abs(runs[i+3].l - m) < tol &&
            Math.abs(runs[i+4].l - m) < tol
          ) {
            const cx = runs[i+2].end - runs[i+2].l / 2;
            // Verify vertical 1:1:3:1:1
            const xi = Math.max(0, Math.min(w - 1, Math.round(cx)));
            let cy0 = y, cy1 = y;
            while (cy0 > 0 && bin[(cy0 - 1) * w + xi] === 1) cy0--;
            while (cy1 < h - 1 && bin[(cy1 + 1) * w + xi] === 1) cy1++;
            const cMid = cy1 - cy0 + 1;
            if (Math.abs(cMid - 3 * m) > m * 1.8) continue;
            const cy = (cy0 + cy1) / 2;
            // Merge nearby hits
            let merged = false;
            for (const c of candidates) {
              if (Math.hypot(c.x - cx, c.y - cy) < m * 2.5) {
                c.x = (c.x * c.n + cx) / (c.n + 1);
                c.y = (c.y * c.n + cy) / (c.n + 1);
                c.m = (c.m * c.n + m) / (c.n + 1);
                c.n++;
                merged = true;
                break;
              }
            }
            if (!merged) candidates.push({ x: cx, y: cy, m, n: 1 });
          }
        }
      }
    }
    candidates.sort((a, b) => b.n - a.n);
    return candidates.slice(0, 6);
  }

  function decodeFromBinary(bin, w, h) {
    const centers = findFinderCenters(bin, w, h);
    if (centers.length < 3) return null;
    // Try triples of top candidates
    for (let a = 0; a < Math.min(centers.length, 4); a++) {
      for (let b = a + 1; b < Math.min(centers.length, 5); b++) {
        for (let c = b + 1; c < Math.min(centers.length, 6); c++) {
          const pts = [centers[a], centers[b], centers[c]];
          // Find top-left (vertex closest to right angle)
          let tl = 0, bestDot = Infinity;
          for (let i = 0; i < 3; i++) {
            const p0 = pts[i], p1 = pts[(i + 1) % 3], p2 = pts[(i + 2) % 3];
            const d1x = p1.x - p0.x, d1y = p1.y - p0.y;
            const d2x = p2.x - p0.x, d2y = p2.y - p0.y;
            const l1 = Math.hypot(d1x, d1y), l2 = Math.hypot(d2x, d2y);
            if (l1 < 5 || l2 < 5) continue;
            const cos = Math.abs((d1x * d2x + d1y * d2y) / (l1 * l2));
            if (cos < bestDot) { bestDot = cos; tl = i; }
          }
          if (bestDot > 0.25) continue;
          const pTL = pts[tl];
          let pTR = pts[(tl + 1) % 3], pBL = pts[(tl + 2) % 3];
          // Orient so cross((TR-TL),(BL-TL)) > 0 (screen coords: y down)
          const cross = (pTR.x - pTL.x) * (pBL.y - pTL.y) - (pTR.y - pTL.y) * (pBL.x - pTL.x);
          if (cross < 0) { const tmp = pTR; pTR = pBL; pBL = tmp; }

          const avgMod = (pTL.m + pTR.m + pBL.m) / 3;
          const distTR = Math.hypot(pTR.x - pTL.x, pTR.y - pTL.y);
          const distBL = Math.hypot(pBL.x - pTL.x, pBL.y - pTL.y);
          const estSize = Math.round(((distTR + distBL) / 2) / avgMod + 7);
          const candidatesSize = [Math.round((estSize - 17) / 4) * 4 + 17];
          candidatesSize.push(candidatesSize[0] - 4, candidatesSize[0] + 4);

          for (const sz of candidatesSize) {
            if (sz < 21 || sz > 57) continue;
            const span = sz - 7;
            const vxX = (pTR.x - pTL.x) / span, vxY = (pTR.y - pTL.y) / span;
            const vyX = (pBL.x - pTL.x) / span, vyY = (pBL.y - pTL.y) / span;
            const orgX = pTL.x - 3 * vxX - 3 * vyX;
            const orgY = pTL.y - 3 * vxY - 3 * vyY;
            const mat = Array.from({ length: sz }, () => new Uint8Array(sz));
            for (let r = 0; r < sz; r++) {
              for (let col = 0; col < sz; col++) {
                const px = Math.round(orgX + col * vxX + r * vyX);
                const py = Math.round(orgY + col * vxY + r * vyY);
                if (px >= 0 && px < w && py >= 0 && py < h) mat[r][col] = bin[py * w + px];
              }
            }
            const res = decodeMatrix(mat);
            if (res) return res;
          }
        }
      }
    }
    return null;
  }

  function decodeFromRGBA(rgba, w, h) {
    if (!rgba || w < 21 || h < 21) return null;
    const gray = new Uint8Array(w * h);
    let min = 255, max = 0, sum = 0;
    for (let i = 0; i < w * h; i++) {
      const a = rgba[i * 4 + 3] / 255;
      const r = rgba[i * 4] * a + 255 * (1 - a);
      const g = rgba[i * 4 + 1] * a + 255 * (1 - a);
      const b = rgba[i * 4 + 2] * a + 255 * (1 - a);
      const l = Math.round(0.299 * r + 0.587 * g + 0.114 * b);
      gray[i] = l;
      if (l < min) min = l;
      if (l > max) max = l;
      sum += l;
    }
    const mean = sum / (w * h);
    const thresholds = [Math.round((min + max) / 2), Math.round(mean), 128];
    for (const invert of [false, true]) {
      for (const th of thresholds) {
        const bin = new Uint8Array(w * h);
        for (let i = 0; i < gray.length; i++) {
          const dark = gray[i] < th ? 1 : 0;
          bin[i] = invert ? (1 - dark) : dark;
        }
        const res = decodeFromBinary(bin, w, h);
        if (res) return Object.assign(res, { inverted: invert });
      }
    }
    return null;
  }

  // --- Pure-Math SVG Vector QR Matrix Extractor (NEVER touches live DOM!) ---
  function extractRectsFromSvgText(svgText) {
    const rects = [];
    // Parse <rect ...> tags
    const rectRe = /<rect\b([^>]*?)\/?>/gi;
    let m;
    while ((m = rectRe.exec(svgText)) !== null) {
      const attr = m[1];
      const getNum = (name, def) => {
        const am = attr.match(new RegExp('\\b' + name + '\\s*=\\s*["\']([^"\']+)["\']', 'i'));
        return am ? parseFloat(am[1]) : def;
      };
      const fillM = attr.match(/\bfill\s*=\s*["']([^"']+)["']/i);
      const fill = fillM ? fillM[1].trim().toLowerCase() : '';
      // Skip large white background rects
      if (/^(#fff|#ffffff|white|none|transparent)$/i.test(fill)) continue;
      const x = getNum('x', 0), y = getNum('y', 0);
      const rw = getNum('width', 0), rh = getNum('height', 0);
      if (rw > 0 && rh > 0 && Math.abs(rw - rh) <= Math.max(rw, rh) * 0.25) {
        rects.push({ x, y, w: rw, h: rh });
      }
    }
    // Parse <path d="M...h...v...h...z"> rectangular module subpaths
    const pathRe = /<path\b([^>]*?)\/?>/gi;
    while ((m = pathRe.exec(svgText)) !== null) {
      const attr = m[1];
      const fillM = attr.match(/\bfill\s*=\s*["']([^"']+)["']/i);
      const fill = fillM ? fillM[1].trim().toLowerCase() : '';
      if (/^(#fff|#ffffff|white|none|transparent)$/i.test(fill)) continue;
      const dM = attr.match(/\bd\s*=\s*["']([^"']+)["']/i);
      if (!dM) continue;
      const subpaths = dM[1].split(/[zZ]/);
      let cx = 0, cy = 0;
      for (const sp of subpaths) {
        const mCmd = sp.match(/([Mm])\s*(-?\d*\.?\d+)[\s,]+(-?\d*\.?\d+)\s*(.*)$/);
        if (!mCmd) continue;
        const rel = mCmd[1] === 'm';
        const sx = (rel ? cx : 0) + parseFloat(mCmd[2]);
        const sy = (rel ? cy : 0) + parseFloat(mCmd[3]);
        const rest = mCmd[4].trim();
        // Match h w v h OR H x2 V y2
        const hv = rest.match(/^([hH])\s*(-?\d*\.?\d+)\s*([vV])\s*(-?\d*\.?\d+)/);
        if (hv) {
          const rw = hv[1] === 'h' ? parseFloat(hv[2]) : parseFloat(hv[2]) - sx;
          const rh = hv[3] === 'v' ? parseFloat(hv[4]) : parseFloat(hv[4]) - sy;
          const nx = rw >= 0 ? sx : sx + rw;
          const ny = rh >= 0 ? sy : sy + rh;
          if (Math.abs(rw) > 0 && Math.abs(rh) > 0 && Math.abs(rw) <= 200) {
            rects.push({ x: nx, y: ny, w: Math.abs(rw), h: Math.abs(rh) });
          }
        }
        cx = sx; cy = sy;
      }
    }
    return rects;
  }

  function decodeSvgVectorQR(svgText) {
    const rects = extractRectsFromSvgText(svgText);
    if (rects.length < 100) return null;
    // Estimate module unit size = median of small rect widths
    const widths = rects.map(r => r.w).filter(w => w > 0).sort((a, b) => a - b);
    const mod = widths[Math.floor(widths.length * 0.25)];
    if (!mod || mod <= 0) return null;
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const r of rects) {
      if (r.w > mod * 20) continue; // ignore backdrop
      minX = Math.min(minX, r.x);
      minY = Math.min(minY, r.y);
      maxX = Math.max(maxX, r.x + r.w);
      maxY = Math.max(maxY, r.y + r.h);
    }
    const cols = Math.round((maxX - minX) / mod);
    const rows = Math.round((maxY - minY) / mod);
    if (cols < 21 || rows < 21 || Math.abs(cols - rows) > 2 || cols > 57) return null;
    const size = Math.round((Math.max(cols, rows) - 17) / 4) * 4 + 17;
    if (size < 21 || size > 57) return null;
    const mat = Array.from({ length: size }, () => new Uint8Array(size));
    for (const r of rects) {
      if (r.w > mod * 20) continue;
      const c0 = Math.max(0, Math.round((r.x - minX) / mod));
      const r0 = Math.max(0, Math.round((r.y - minY) / mod));
      const spanC = Math.max(1, Math.round(r.w / mod));
      const spanR = Math.max(1, Math.round(r.h / mod));
      for (let rr = r0; rr < Math.min(size, r0 + spanR); rr++)
        for (let cc = c0; cc < Math.min(size, c0 + spanC); cc++)
          mat[rr][cc] = 1;
    }
    const direct = decodeMatrix(mat);
    if (direct) return Object.assign(direct, { source: 'svg-vector-rects' });

    // Also try rasterized binary path if quiet-zone/offset shifted slightly
    const scale = 3, pad = 12;
    const bw = size * scale + pad * 2, bh = size * scale + pad * 2;
    const bin = new Uint8Array(bw * bh);
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!mat[r][c]) continue;
        for (let dy = 0; dy < scale; dy++)
          for (let dx = 0; dx < scale; dx++)
            bin[(pad + r * scale + dy) * bw + (pad + c * scale + dx)] = 1;
      }
    }
    const res = decodeFromBinary(bin, bw, bh);
    return res ? Object.assign(res, { source: 'svg-vector-binary' }) : null;
  }

  function decodeRasterDataUri(dataUri) {
    return new Promise((resolve) => {
      if (typeof Image === 'undefined' || typeof document === 'undefined') {
        resolve(null);
        return;
      }
      if (!/^data:image\/(png|jpe?g|gif|webp|bmp);base64,/i.test(dataUri)) {
        resolve(null);
        return;
      }
      const img = new Image();
      img.onload = function () {
        try {
          const maxDim = 900;
          const ratio = Math.min(1, maxDim / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
          const w = Math.max(1, Math.round((img.naturalWidth || 1) * ratio));
          const h = Math.max(1, Math.round((img.naturalHeight || 1) * ratio));
          const canvas = document.createElement('canvas');
          canvas.width = w;
          canvas.height = h;
          const ctx = canvas.getContext('2d', { willReadFrequently: true });
          ctx.fillStyle = '#ffffff';
          ctx.fillRect(0, 0, w, h);
          ctx.drawImage(img, 0, 0, w, h);
          const data = ctx.getImageData(0, 0, w, h).data;
          const res = decodeFromRGBA(data, w, h);
          resolve(res ? Object.assign(res, { source: 'raster-data-uri', width: w, height: h }) : null);
        } catch (_) {
          resolve(null);
        }
      };
      img.onerror = () => resolve(null);
      img.src = dataUri;
    });
  }

  root.LureQR = {
    decodeMatrix,
    decodeFromBinary,
    decodeFromRGBA,
    decodeSvgVectorQR,
    decodeRasterDataUri,
    extractRectsFromSvgText,
    rsDecode
  };
})(typeof window !== 'undefined' ? window : globalThis);
