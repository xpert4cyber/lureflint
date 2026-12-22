/* Lureflint Static Lure Dissector Engine
 * 100% Client-Side • Pure Inert Text/Token Analysis • Zero Execution • Zero eval() • Zero iframe
 */
(function (root) {
  'use strict';

  const C = root.LureCrypto;
  const QR = root.LureQR;

  // --- 1. Inert HTML / SVG / XML Tokenizer (never touches live DOM or loads external resources) ---
  function tokenizeMarkup(src) {
    const tokens = [];
    const len = src.length;
    let i = 0;
    let line = 1;

    const countLines = (s) => {
      for (let k = 0; k < s.length; k++) if (s.charCodeAt(k) === 10) line++;
    };

    while (i < len) {
      const lt = src.indexOf('<', i);
      if (lt === -1) {
        const text = src.slice(i);
        if (text.trim()) tokens.push({ type: 'text', value: text, line });
        break;
      }
      if (lt > i) {
        const text = src.slice(i, lt);
        if (text.trim()) tokens.push({ type: 'text', value: text, line });
        countLines(text);
      }
      i = lt;

      // Comment
      if (src.startsWith('<!--', i)) {
        const end = src.indexOf('-->', i + 4);
        const raw = end === -1 ? src.slice(i) : src.slice(i, end + 3);
        tokens.push({ type: 'comment', value: raw.slice(4, end === -1 ? undefined : -3), line });
        countLines(raw);
        i = end === -1 ? len : end + 3;
        continue;
      }
      // CDATA
      if (src.startsWith('<![CDATA[', i)) {
        const end = src.indexOf(']]>', i + 9);
        const raw = end === -1 ? src.slice(i) : src.slice(i, end + 3);
        tokens.push({ type: 'cdata', value: raw.slice(9, end === -1 ? undefined : -3), line });
        countLines(raw);
        i = end === -1 ? len : end + 3;
        continue;
      }
      // Doctype / Processing instruction
      if (src.startsWith('<!', i) || src.startsWith('<?', i)) {
        const gt = src.indexOf('>', i + 2);
        const raw = gt === -1 ? src.slice(i) : src.slice(i, gt + 1);
        tokens.push({ type: src[i + 1] === '?' ? 'pi' : 'doctype', value: raw, line });
        countLines(raw);
        i = gt === -1 ? len : gt + 1;
        continue;
      }
      // Closing tag
      if (src[i + 1] === '/') {
        const gt = src.indexOf('>', i + 2);
        const raw = gt === -1 ? src.slice(i) : src.slice(i, gt + 1);
        const nameMatch = raw.match(/^<\/\s*([a-zA-Z0-9:_-]+)/);
        if (nameMatch) tokens.push({ type: 'close', tag: nameMatch[1].toLowerCase(), line });
        countLines(raw);
        i = gt === -1 ? len : gt + 1;
        continue;
      }
      // Opening tag
      const openMatch = src.slice(i).match(/^<\s*([a-zA-Z][a-zA-Z0-9:_-]*)/);
      if (!openMatch) {
        i++;
        continue;
      }
      const tag = openMatch[1].toLowerCase();
      const startLine = line;
      let j = i + openMatch[0].length;
      const attrs = {};
      const attrList = [];
      let selfClose = false;

      while (j < len) {
        while (j < len && /\s/.test(src[j])) {
          if (src[j] === '\n') line++;
          j++;
        }
        if (j >= len) break;
        if (src[j] === '>') { j++; break; }
        if (src[j] === '/' && src[j + 1] === '>') { selfClose = true; j += 2; break; }
        const nameStart = j;
        while (j < len && /[^\s=/>]/.test(src[j])) j++;
        const attrName = src.slice(nameStart, j).toLowerCase();
        if (!attrName) { j++; continue; }
        while (j < len && /\s/.test(src[j])) { if (src[j] === '\n') line++; j++; }
        let attrVal = '';
        if (src[j] === '=') {
          j++;
          while (j < len && /\s/.test(src[j])) { if (src[j] === '\n') line++; j++; }
          if (src[j] === '"' || src[j] === "'") {
            const q = src[j++];
            const vs = j;
            while (j < len && src[j] !== q) { if (src[j] === '\n') line++; j++; }
            attrVal = src.slice(vs, j);
            if (j < len) j++;
          } else {
            const vs = j;
            while (j < len && /[^\s>]/.test(src[j])) j++;
            attrVal = src.slice(vs, j);
          }
        }
        attrs[attrName] = attrVal;
        attrList.push({ name: attrName, value: attrVal, line: startLine });
      }

      tokens.push({ type: 'open', tag, attrs, attrList, selfClose, line: startLine });
      i = j;

      // Capture raw body for <script> and <style>
      if (!selfClose && (tag === 'script' || tag === 'style')) {
        const closeRe = new RegExp('</\\s*' + tag + '\\s*>', 'i');
        const rest = src.slice(i);
        const cm = closeRe.exec(rest);
        const body = cm ? rest.slice(0, cm.index) : rest;
        tokens.push({ type: tag + '_body', value: body, line });
        countLines(body);
        if (cm) {
          tokens.push({ type: 'close', tag, line });
          i += cm.index + cm[0].length;
        } else {
          i = len;
        }
      }
      // Capture raw inner content for <foreignObject>
      if (!selfClose && tag === 'foreignobject') {
        const closeRe = /<\/\s*foreignobject\s*>/i;
        const rest = src.slice(i);
        const cm = closeRe.exec(rest);
        const body = cm ? rest.slice(0, cm.index) : rest;
        tokens.push({ type: 'foreign_body', value: body, line });
        countLines(body);
        if (cm) {
          tokens.push({ type: 'close', tag, line });
          i += cm.index + cm[0].length;
        } else {
          i = len;
        }
      }
    }
    return tokens;
  }

  // --- 2. Safe Static JS String Expression Resolver (ZERO eval / ZERO Function) ---
  function unescapeJsString(s) {
    return String(s || '')
      .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, h) => {
        try { return String.fromCodePoint(parseInt(h, 16)); } catch (_) { return ''; }
      })
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\([0-7]{1,3})/g, (_, o) => String.fromCharCode(parseInt(o, 8)))
      .replace(/\\n/g, '\n').replace(/\\r/g, '\r').replace(/\\t/g, '\t')
      .replace(/\\'/g, "'").replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  }

  function extractVarStringMap(script) {
    const map = {};
    // Simple declarations: const/let/var x = "literal" or 'literal' or `literal`
    const re = /\b(?:var|let|const)\s+([a-zA-Z_$][\w$]*)\s*=\s*(['"`])((?:\\.|(?!\2)[\s\S])*)\2\s*[;\n]/g;
    let m;
    while ((m = re.exec(script)) !== null) {
      map[m[1]] = unescapeJsString(m[3]);
    }
    // Array literals of strings: var a = ["foo","bar"]
    const arrMap = {};
    const arrRe = /\b(?:var|let|const)\s+([a-zA-Z_$][\w$]*)\s*=\s*\[([^\]]{1,8000})\]/g;
    while ((m = arrRe.exec(script)) !== null) {
      const items = [];
      const sRe = /(['"`])((?:\\.|(?!\1)[\s\S])*)\1/g;
      let sm;
      while ((sm = sRe.exec(m[2])) !== null) items.push(unescapeJsString(sm[2]));
      if (items.length) arrMap[m[1]] = items;
    }
    // Simple concatenations referencing existing vars: const c = a + b + "..."
    const catRe = /\b(?:var|let|const)\s+([a-zA-Z_$][\w$]*)\s*=\s*([^;\n]{3,2000})[;\n]/g;
    while ((m = catRe.exec(script)) !== null) {
      if (map[m[1]] !== undefined) continue;
      const val = resolveJsExpr(m[2].trim(), map, arrMap, 0);
      if (val !== null && val.length > 0 && val.length < 100000) map[m[1]] = val;
    }
    return { map, arrMap };
  }

  function splitTopLevelPlus(expr) {
    const parts = [];
    let cur = '', quote = null, depth = 0;
    for (let i = 0; i < expr.length; i++) {
      const ch = expr[i];
      if (quote) {
        cur += ch;
        if (ch === '\\' && i + 1 < expr.length) { cur += expr[++i]; continue; }
        if (ch === quote) quote = null;
      } else {
        if (ch === '"' || ch === "'" || ch === '`') { quote = ch; cur += ch; }
        else if (ch === '(' || ch === '[') { depth++; cur += ch; }
        else if (ch === ')' || ch === ']') { depth = Math.max(0, depth - 1); cur += ch; }
        else if (ch === '+' && depth === 0) { parts.push(cur.trim()); cur = ''; }
        else cur += ch;
      }
    }
    if (cur.trim()) parts.push(cur.trim());
    return parts;
  }

  function resolveJsExpr(expr, varMap, arrMap, depth) {
    if (!expr || depth > 5) return null;
    expr = expr.trim();
    if (expr.startsWith('(') && expr.endsWith(')')) {
      const inner = resolveJsExpr(expr.slice(1, -1), varMap, arrMap, depth + 1);
      if (inner !== null) return inner;
    }
    // Plus concatenation
    const parts = splitTopLevelPlus(expr);
    if (parts.length > 1) {
      let acc = '';
      for (const p of parts) {
        const v = resolveJsExpr(p, varMap, arrMap, depth + 1);
        if (v === null) return null;
        acc += v;
      }
      return acc;
    }
    // Quoted literal
    if ((expr[0] === '"' && expr.endsWith('"')) || (expr[0] === "'" && expr.endsWith("'")) || (expr[0] === '`' && expr.endsWith('`'))) {
      if (expr.length >= 2) return unescapeJsString(expr.slice(1, -1));
    }
    // Variable reference
    if (/^[a-zA-Z_$][\w$]*$/.test(expr) && varMap && Object.prototype.hasOwnProperty.call(varMap, expr)) {
      return varMap[expr];
    }
    // atob(...)
    let m = expr.match(/^(?:window\.)?atob\s*\(([\s\S]+)\)$/);
    if (m) {
      const inner = resolveJsExpr(m[1], varMap, arrMap, depth + 1);
      if (inner !== null) {
        try { return atob(inner.replace(/\s+/g, '')); } catch (_) { return null; }
      }
    }
    // decodeURIComponent(...) / unescape(...)
    m = expr.match(/^(?:decodeURIComponent|decodeURI|unescape)\s*\(([\s\S]+)\)$/);
    if (m) {
      const inner = resolveJsExpr(m[1], varMap, arrMap, depth + 1);
      if (inner !== null) {
        try { return decodeURIComponent(inner); } catch (_) { return inner; }
      }
    }
    // String.fromCharCode(...)
    m = expr.match(/^String\.fromCharCode\s*\(([\s\S]+)\)$/);
    if (m) {
      const nums = m[1].split(',').map(x => {
        const t = x.trim();
        return /^0x/i.test(t) ? parseInt(t, 16) : parseInt(t, 10);
      });
      if (nums.length && nums.every(n => Number.isFinite(n) && n >= 0 && n <= 65535)) {
        return String.fromCharCode(...nums);
      }
    }
    // .split('').reverse().join('')
    m = expr.match(/^([\s\S]+)\.split\(\s*['"]['"]\s*\)\.reverse\(\)\.join\(\s*['"]['"]\s*\)$/);
    if (m) {
      const inner = resolveJsExpr(m[1], varMap, arrMap, depth + 1);
      if (inner !== null) return inner.split('').reverse().join('');
    }
    // arr.join(sep)
    m = expr.match(/^([a-zA-Z_$][\w$]*)\.join\(\s*(['"`]?)([^'"`]*)\2\s*\)$/);
    if (m && arrMap && arrMap[m[1]]) {
      return arrMap[m[1]].join(unescapeJsString(m[3] || ''));
    }
    // inline array literal ["a","b"].join("")
    m = expr.match(/^\[([^\]]+)\]\.join\(\s*(['"`]?)([^'"`]*)\2\s*\)$/);
    if (m) {
      const items = [];
      const sRe = /(['"`])((?:\\.|(?!\1)[\s\S])*)\1/g;
      let sm;
      while ((sm = sRe.exec(m[1])) !== null) items.push(unescapeJsString(sm[2]));
      if (items.length) return items.join(unescapeJsString(m[3] || ''));
    }
    return null;
  }

  // --- 3. PowerShell / MSHTA / CMD / Shell Deobfuscator ---
  function deobfuscateCommand(raw) {
    const steps = [];
    let current = String(raw || '').trim();
    if (!current) return { original: raw, decoded: '', layers: [] };

    // Remove PowerShell backticks inside tokens
    if (/`[a-zA-Z]/.test(current)) {
      const stripped = current.replace(/`([a-zA-Z0-9])/g, '$1');
      if (stripped !== current) {
        steps.push({ name: 'PowerShell Backtick De-obfuscation', value: stripped });
        current = stripped;
      }
    }
    // Remove cmd caret escapes
    if (/\^[a-zA-Z0-9:\/\\."'-]/.test(current)) {
      const stripped = current.replace(/\^(.)/g, '$1');
      if (stripped !== current && /powershell|mshta|cmd|http|curl|certutil/i.test(stripped)) {
        steps.push({ name: 'CMD Caret (^) Strip', value: stripped });
        current = stripped;
      }
    }
    // Join simple PowerShell quoted concatenations 'po'+'wer'+'shell'
    if (/['"]\s*\+\s*['"]/.test(current)) {
      const joined = current.replace(/(['"])\s*\+\s*\1/g, '');
      if (joined !== current) {
        steps.push({ name: 'Quoted String Concatenation Collapse', value: joined });
        current = joined;
      }
    }
    // Decode PowerShell -enc / -e / -encodedcommand (UTF-16LE Base64)
    const psEncRe = /(?:^|\s)-(?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+["']?([A-Za-z0-9+/=]{16,})["']?/gi;
    let m;
    while ((m = psEncRe.exec(current)) !== null) {
      const bytes = C.base64ToBytes(m[1]);
      if (bytes.length >= 6) {
        const dec = C.utf16leLikely(bytes) ? C.decodeUtf16le(bytes) : new TextDecoder('utf-8', { fatal: false }).decode(bytes);
        steps.push({ name: 'PowerShell -EncodedCommand (UTF-16LE Base64)', value: dec });
        // Check nested FromBase64String inside decoded PS
        const nested = dec.match(/FromBase64String\(\s*["']([A-Za-z0-9+/=]{12,})["']\s*\)/i);
        if (nested) {
          const nb = C.base64ToBytes(nested[1]);
          steps.push({
            name: 'Nested [Convert]::FromBase64String',
            value: C.utf16leLikely(nb) ? C.decodeUtf16le(nb) : C.asciiSample(nb, 2000)
          });
        }
      }
    }
    // Decode standalone FromBase64String
    const fbsRe = /FromBase64String\(\s*["']([A-Za-z0-9+/=]{12,})["']\s*\)/gi;
    while ((m = fbsRe.exec(current)) !== null) {
      const bytes = C.base64ToBytes(m[1]);
      if (bytes.length) {
        const dec = C.utf16leLikely(bytes) ? C.decodeUtf16le(bytes) : C.asciiSample(bytes, 4000);
        steps.push({ name: '[Convert]::FromBase64String', value: dec });
      }
    }
    // Decode mshta / inline javascript:/vbscript:
    const mshtaRe = /mshta(?:\.exe)?\s+["']?((?:https?:\/\/|javascript:|vbscript:)[^"'\r\n]+)["']?/gi;
    while ((m = mshtaRe.exec(current)) !== null) {
      steps.push({ name: 'MSHTA Target Extracted', value: m[1] });
    }
    // Decode inline echo ... | base64 -d (macOS/Linux ClickFix)
    const b64Pipe = current.match(/echo\s+(?:-[ne]\s+)?["']?([A-Za-z0-9+/=]{12,})["']?\s*\|\s*base64\s+(?:-d|--decode)/i);
    if (b64Pipe) {
      const bytes = C.base64ToBytes(b64Pipe[1]);
      if (bytes.length) {
        steps.push({ name: 'Shell echo | base64 -d', value: new TextDecoder('utf-8', { fatal: false }).decode(bytes) });
      }
    }
    // Extract LOLBin flags summary
    const flags = [];
    if (/-(?:w|win|windowstyle)\s+(?:hidden|1)/i.test(current)) flags.push('Hidden Window (-w hidden)');
    if (/-(?:nop|noprofile)/i.test(current)) flags.push('No Profile (-nop)');
    if (/-(?:ep|exec|executionpolicy)\s+bypass/i.test(current)) flags.push('ExecutionPolicy Bypass');
    if (/-(?:noni|noninteractive)/i.test(current)) flags.push('Non-Interactive');
    if (/\b(?:iex|invoke-expression)\b/i.test(current)) flags.push('Dynamic Invoke (IEX)');
    if (/\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile)\b/i.test(current)) flags.push('Remote Fetch');
    if (/conhost(?:\.exe)?\s+--headless/i.test(current)) flags.push('Headless Console Host');
    if (/\bmshta\b/i.test(current)) flags.push('MSHTA Script Execution');
    if (/\bcertutil\b.*-urlcache/i.test(current)) flags.push('Certutil Download');
    if (/\bregsvr32\b.*\/i:/i.test(current)) flags.push('Squiblydoo Regsvr32');

    return {
      original: raw,
      decoded: steps.length ? steps[steps.length - 1].value : current,
      layers: steps,
      flags
    };
  }

  // --- 4. Pure-JS Safe Code Beautifier (replaces jsbeautifier.org) ---
  function beautifyCode(code) {
    let s = String(code || '').replace(/\r\n/g, '\n');
    if (s.length > 180000) return s; // protect responsiveness on huge dumps
    // Quick pretty format for minified JS/XML/HTML
    let out = '';
    let indent = 0;
    let inStr = null;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      const prev = s[i - 1];
      if (inStr) {
        out += ch;
        if (ch === inStr && prev !== '\\') inStr = null;
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') {
        inStr = ch;
        out += ch;
        continue;
      }
      if (ch === '{' || ch === '[') {
        out += ch + '\n' + '  '.repeat(++indent);
      } else if (ch === '}' || ch === ']') {
        indent = Math.max(0, indent - 1);
        out += '\n' + '  '.repeat(indent) + ch;
      } else if (ch === ';') {
        out += ';\n' + '  '.repeat(indent);
      } else if (ch === '\n') {
        out += '\n' + '  '.repeat(indent);
      } else {
        out += ch;
      }
    }
    return out.replace(/\n[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
  }

  // --- 5. Detect Input Type ---
  function detectInputType(text, filename) {
    const ext = (filename || '').split('.').pop().toLowerCase();
    const low = text.slice(0, 4000).toLowerCase();
    if (ext === 'svg' || ext === 'svgz' || (low.includes('<svg') && !low.includes('<!doctype html'))) return 'SVG';
    if (ext === 'hta' || low.includes('<hta:application')) return 'HTA';
    if (ext === 'eml' || (/^(?:from|to|subject|mime-version|received):/im.test(text.slice(0, 1000)) && text.includes('Content-Type:'))) return 'EML';
    if (ext === 'js' || ext === 'jse') return 'JS';
    if (ext === 'vbs' || ext === 'vbe') return 'VBS';
    if (ext === 'ps1') return 'PS1';
    if (low.includes('<html') || low.includes('<!doctype html') || low.includes('<script')) return 'HTML';
    return 'TEXT';
  }

  // --- 6. Build Safe Findings & Core Dissection ---
  async function analyze(rawInput, opts) {
    opts = opts || {};
    const text = String(rawInput || '');
    const filename = opts.filename || 'pasted-lure.txt';
    const depth = opts.depth || 0;
    const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    const inputType = detectInputType(text, filename);
    const tokens = tokenizeMarkup(text);
    const findings = [];
    const clickfix = [];
    const svgFindings = [];
    const smuggled = [];
    const qrResults = [];
    const decodedDataUris = [];
    const scripts = [];
    const nestedAnalyses = [];
    const allDecodedText = [text];

    const addFinding = (severity, category, title, detail, mitre, line, evidence) => {
      findings.push({ severity, category, title, detail, mitre: mitre || '', line: line || 0, evidence: (evidence || '').slice(0, 500) });
    };

    // Collect scripts, foreignObjects, SVG dangerous tags/attrs, data URIs, hidden blob holders
    const hiddenContainers = [];
    let hasSvgRoot = false;
    let hasHtaTag = false;
    const externalLinks = [];
    const rasterImageDataUris = [];

    for (const tok of tokens) {
      if (tok.type === 'open') {
        if (tok.tag === 'svg') hasSvgRoot = true;
        if (tok.tag === 'hta:application') {
          hasHtaTag = true;
          addFinding('critical', 'HTA', 'HTA:APPLICATION Host Descriptor', 'HTML Application executes with full local OS privileges via mshta.exe.', 'T1218.005', tok.line, JSON.stringify(tok.attrs));
        }
        if (tok.tag === 'script') {
          if (hasSvgRoot || inputType === 'SVG') {
            svgFindings.push({ kind: '<script> in SVG', line: tok.line, severity: 'critical', detail: 'Embedded script executes when standalone SVG opens in browser.', snippet: tok.attrs.src || tok.attrs.href || tok.attrs['xlink:href'] || '(inline body)' });
            addFinding('critical', 'SVG', 'Embedded <script> Element in SVG', 'Executable script tag inside SVG vector attachment.', 'T1059.007', tok.line, tok.attrs.src || '(inline)');
          }
          if (tok.attrs.src) {
            externalLinks.push({ type: 'script-src', url: tok.attrs.src, line: tok.line });
            if (/^data:/i.test(tok.attrs.src)) {
              decodedDataUris.push({ attr: 'script[src]', uri: tok.attrs.src, line: tok.line });
            }
          }
        }
        if (tok.tag === 'foreignobject') {
          svgFindings.push({ kind: '<foreignObject>', line: tok.line, severity: 'high', detail: 'Embeds arbitrary HTML/XHTML inside an SVG canvas — classic phishing login/smuggling wrapper.', snippet: 'attributes: ' + JSON.stringify(tok.attrs) });
          addFinding('high', 'SVG', '<foreignObject> Embedded HTML Container', 'Common phishing vector to render full HTML forms or smuggling scripts inside .svg.', 'T1027', tok.line, JSON.stringify(tok.attrs));
        }
        if (tok.tag === 'animate' || tok.tag === 'set' || tok.tag === 'animatetransform') {
          if (tok.attrs.onbegin || tok.attrs.onend || tok.attrs.onrepeat || /javascript:|data:/i.test(tok.attrs.to || '' + tok.attrs.values || '')) {
            svgFindings.push({ kind: '<' + tok.tag + '> SMIL Trigger', line: tok.line, severity: 'high', detail: 'SMIL animation event or URI mutation can fire JS without user click.', snippet: JSON.stringify(tok.attrs) });
            addFinding('high', 'SVG', 'SMIL Animation Trigger (<' + tok.tag + '>)', 'SVG SMIL element carries executable event handler or suspicious URI value.', 'T1204.002', tok.line, JSON.stringify(tok.attrs));
          }
        }
        if (tok.tag === 'feimage') {
          const h = tok.attrs.href || tok.attrs['xlink:href'] || '';
          if (h) {
            svgFindings.push({ kind: '<feImage> External Reference', line: tok.line, severity: 'medium', detail: 'SVG filter <feImage> can leak NTLM hashes or trigger tracking/SSRF fetches.', snippet: h });
          }
        }
        if (tok.tag === 'use') {
          const h = tok.attrs.href || tok.attrs['xlink:href'] || '';
          if (/^https?:|^data:/i.test(h)) {
            svgFindings.push({ kind: '<use> External/Data Ref', line: tok.line, severity: 'medium', detail: 'SVG <use> pulls external fragment or embedded data URI.', snippet: h });
          }
        }
        if (tok.tag === 'image' || tok.tag === 'img') {
          const src = tok.attrs.href || tok.attrs['xlink:href'] || tok.attrs.src || '';
          if (/^data:image\/(png|jpe?g|gif|webp|bmp);base64,/i.test(src)) {
            rasterImageDataUris.push({ src, line: tok.line, tag: tok.tag });
          } else if (/^https?:\/\//i.test(src)) {
            externalLinks.push({ type: tok.tag + '-src', url: src, line: tok.line });
          }
        }
        if (tok.tag === 'meta' && tok.attrs.content && tok.attrs.content.length > 80) {
          hiddenContainers.push({ source: '<meta name="' + (tok.attrs.name || tok.attrs.property || 'meta') + '">', value: tok.attrs.content, line: tok.line });
        }
        if (tok.tag === 'input' && /hidden/i.test(tok.attrs.type || '') && tok.attrs.value && tok.attrs.value.length > 40) {
          hiddenContainers.push({ source: '<input type="hidden" id="' + (tok.attrs.id || tok.attrs.name || '') + '">', value: tok.attrs.value, line: tok.line });
        }

        // Inspect all attributes for event handlers & dangerous URIs
        for (const a of tok.attrList) {
          if (/^on[a-z]{3,20}$/.test(a.name)) {
            const sev = (hasSvgRoot || inputType === 'SVG') ? 'critical' : 'high';
            svgFindings.push({ kind: a.name + '= Handler', line: a.line, severity: sev, detail: 'Inline event handler on <' + tok.tag + '> executes JavaScript on load or interaction.', snippet: a.name + '="' + a.value.slice(0, 180) + '"' });
            addFinding(sev, 'SVG/HTML', 'Inline Event Handler (' + a.name + '=)', 'Event handler attached to <' + tok.tag + '> element.', 'T1059.007', a.line, a.value);
            scripts.push({ code: a.value, source: '<' + tok.tag + ' ' + a.name + '=>', line: a.line });
          }
          if (['href', 'xlink:href', 'src', 'action', 'formaction', 'data', 'to', 'values'].includes(a.name)) {
            const val = C.decodeHtmlEntities(a.value).trim();
            if (/^data:text\/html/i.test(val) || /^data:image\/svg\+xml/i.test(val) || /^data:application\/hta/i.test(val)) {
              decodedDataUris.push({ attr: '<' + tok.tag + ' ' + a.name + '>', uri: val, line: a.line });
              svgFindings.push({ kind: 'data: URI Payload', line: a.line, severity: 'critical', detail: 'Embedded HTML/SVG/HTA data URI link can bypass email gateways and render phishing forms.', snippet: val.slice(0, 180) });
              addFinding('critical', 'SVG/HTML', 'Weaponized data: URI (' + val.slice(0, 32) + '...)', 'Self-contained payload embedded in <' + tok.tag + ' ' + a.name + '>.', 'T1027.006', a.line, val.slice(0, 220));
            } else if (/^javascript:/i.test(val) || /^vbscript:/i.test(val)) {
              svgFindings.push({ kind: 'javascript:/vbscript: URI', line: a.line, severity: 'high', detail: 'Executable pseudo-protocol link inside <' + tok.tag + '>.', snippet: val.slice(0, 180) });
              addFinding('high', 'SVG/HTML', 'Executable Pseudo-Protocol Link', a.name + ' uses javascript: or vbscript: URI.', 'T1059.007', a.line, val);
              scripts.push({ code: val.replace(/^(?:javascript|vbscript):/i, ''), source: '<' + tok.tag + ' ' + a.name + '>', line: a.line });
            } else if (/^https?:\/\//i.test(val) && !/w3\.org|schemas\.microsoft\.com/i.test(val)) {
              externalLinks.push({ type: tok.tag + '[' + a.name + ']', url: val, line: a.line });
            }
          }
        }
      } else if (tok.type === 'script_body') {
        scripts.push({ code: tok.value, source: '<script>', line: tok.line });
      } else if (tok.type === 'style_body') {
        const imports = tok.value.match(/@import\s+(?:url\()?["']?([^"')\s]+)["']?\)?/gi) || [];
        for (const imp of imports) {
          svgFindings.push({ kind: 'CSS @import', line: tok.line, severity: 'medium', detail: 'External CSS import can beacon opening or load overlay phishing assets.', snippet: imp });
        }
        const cssUrls = tok.value.match(/url\(\s*["']?(https?:\/\/[^"')\s]+|data:image\/[^"')\s]+)["']?\s*\)/gi) || [];
        for (const u of cssUrls) {
          const dm = u.match(/data:image\/(?:png|jpe?g|gif|webp|bmp);base64,[^"')\s]+/i);
          if (dm) rasterImageDataUris.push({ src: dm[0], line: tok.line, tag: 'css-url' });
          else externalLinks.push({ type: 'css-url', url: u, line: tok.line });
        }
      } else if (tok.type === 'foreign_body') {
        allDecodedText.push(tok.value);
        if (depth < 2 && tok.value.trim().length > 12) {
          const sub = await analyze(tok.value, { filename: filename + '::foreignObject@L' + tok.line, depth: depth + 1 });
          nestedAnalyses.push({ label: '<foreignObject> inner markup (line ' + tok.line + ')', analysis: sub });
        }
      }
    }

    // Plain JS/VBS/PS1 input fallback
    if (['JS', 'VBS', 'PS1', 'TEXT'].includes(inputType) && scripts.length === 0) {
      scripts.push({ code: text, source: inputType + ' source', line: 1 });
    }

    // Hidden container extraction (<textarea>, <noscript>, <template>, <desc>, <metadata>)
    const containerTags = ['textarea', 'noscript', 'template', 'desc', 'metadata', 'title'];
    for (const ct of containerTags) {
      const re = new RegExp('<' + ct + '\\b[^>]*>([\\s\\S]*?)<\\/' + ct + '>', 'gi');
      let m;
      while ((m = re.exec(text)) !== null) {
        const val = m[1].trim();
        if (val.length >= 24) {
          const ln = text.slice(0, m.index).split('\n').length;
          hiddenContainers.push({ source: '<' + ct + '>', value: val, line: ln });
        }
      }
    }

    // --- 7. Decode weaponized data: URIs recursively ---
    for (const du of decodedDataUris) {
      const comma = du.uri.indexOf(',');
      if (comma === -1) continue;
      const meta = du.uri.slice(5, comma);
      const body = du.uri.slice(comma + 1);
      let decoded = '';
      if (/;base64/i.test(meta)) {
        const bytes = C.base64ToBytes(body);
        decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      } else {
        try { decoded = decodeURIComponent(body); } catch (_) { decoded = body; }
      }
      du.decoded = decoded;
      allDecodedText.push(decoded);
      if (depth < 2 && decoded.trim().length > 8) {
        const sub = await analyze(decoded, { filename: filename + '::data-uri@L' + du.line, depth: depth + 1 });
        nestedAnalyses.push({ label: 'Decoded ' + du.attr + ' (' + meta.slice(0, 32) + ')', analysis: sub });
      }
    }

    // --- 8. Local QR Code Decoding (Vector SVG + Raster Data URIs) ---
    if (QR) {
      if (hasSvgRoot || inputType === 'SVG' || /<rect\b|<path\b/i.test(text)) {
        try {
          const vecQR = QR.decodeSvgVectorQR(text);
          if (vecQR && vecQR.text) {
            qrResults.push(vecQR);
            allDecodedText.push(vecQR.text);
            addFinding('high', 'QR/Quishing', 'Vector SVG QR Code Decoded Locally', 'Decoded payload (' + vecQR.source + ', v' + vecQR.version + ', EC-' + vecQR.ecLevel + '): ' + C.defang(vecQR.text), 'T1566.002', 0, vecQR.text);
          }
        } catch (_) { /* ignore malformed vector shapes */ }
      }
      for (const rImg of rasterImageDataUris.slice(0, 6)) {
        const rQR = await QR.decodeRasterDataUri(rImg.src);
        if (rQR && rQR.text) {
          qrResults.push(Object.assign(rQR, { line: rImg.line, tag: rImg.tag }));
          allDecodedText.push(rQR.text);
          addFinding('high', 'QR/Quishing', 'Embedded Raster QR Code Decoded', 'Decoded from ' + rImg.tag + ' (line ' + rImg.line + '): ' + C.defang(rQR.text), 'T1566.002', rImg.line, rQR.text);
        }
      }
    }

    // --- 9. ClickFix / Fake-CAPTCHA Clipboard Hijack Extraction ---
    const fullScript = scripts.map(s => s.code).join('\n\n');
    const visibleText = text.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');
    const lureKeywords = [
      { re: /cloudflare|turnstile/i, label: 'Cloudflare Turnstile Spoof' },
      { re: /recaptcha|i['’]?m not a robot|verify you are human/i, label: 'Fake CAPTCHA / Human Verification' },
      { re: /win\s*\+\s*r|windows\s*(?:key|\+)\s*r/i, label: 'Win+R Run Dialog Instruction' },
      { re: /ctrl\s*\+\s*v|command\s*\+\s*v|cmd\s*\+\s*v/i, label: 'Ctrl/Cmd+V Paste Instruction' },
      { re: /press\s+enter|verification\s+id|ray\s+id/i, label: 'Execute/Ray-ID Social Engineering' },
      { re: /open\s+terminal|spotlight\s+search/i, label: 'macOS Terminal ClickFix Instruction' },
      { re: /fix\s+(?:this|the)\s+(?:error|issue|problem)|browser\s+update|dns\s+cache/i, label: 'Browser/System Fix Pretext' }
    ];
    const lureHits = lureKeywords.filter(k => k.re.test(visibleText)).map(k => k.label);
    if (lureHits.length >= 2) {
      addFinding('high', 'ClickFix', 'Fake-CAPTCHA / ClickFix Social-Engineering Lure', 'Detected lure cues: ' + lureHits.join(', '), 'T1204.004', 0, lureHits.join(' | '));
    }

    for (const sc of scripts) {
      const { map: varMap, arrMap } = extractVarStringMap(sc.code);

      // Pattern A: navigator.clipboard.writeText(expr)
      const wtRe = /navigator\.clipboard\.writeText\s*\(([\s\S]{1,4000}?)\)\s*[;.,\n)]/g;
      let m;
      while ((m = wtRe.exec(sc.code)) !== null) {
        const expr = m[1].trim();
        const resolved = resolveJsExpr(expr, varMap, arrMap, 0) || expr;
        const dec = deobfuscateCommand(resolved);
        const ln = sc.line + sc.code.slice(0, m.index).split('\n').length - 1;
        clickfix.push({ api: 'navigator.clipboard.writeText', line: ln, rawExpr: expr, resolved, deobfuscation: dec });
        allDecodedText.push(resolved, dec.decoded);
        addFinding('critical', 'ClickFix', 'Clipboard Hijack via navigator.clipboard.writeText', 'Automatically copies payload to victim clipboard for Win+R/Terminal paste execution.', 'T1204.004', ln, resolved);
        if (dec.layers && dec.layers.length) {
          addFinding('critical', 'LOLBin', 'Obfuscated Execution Layer Decoded (' + dec.layers[0].name + ')', (dec.flags && dec.flags.length ? 'Flags: ' + dec.flags.join(', ') : 'Encoded command payload unwrapped statically.'), 'T1059.001', ln, dec.decoded.slice(0, 260));
        }
      }

      // Pattern B: clipboardData.setData('text', expr)
      const cdRe = /clipboardData\.setData\s*\(\s*['"][^'"]+['"]\s*,\s*([\s\S]{1,4000}?)\)\s*[;\n]/g;
      while ((m = cdRe.exec(sc.code)) !== null) {
        const expr = m[1].trim();
        const resolved = resolveJsExpr(expr, varMap, arrMap, 0) || expr;
        const dec = deobfuscateCommand(resolved);
        const ln = sc.line + sc.code.slice(0, m.index).split('\n').length - 1;
        clickfix.push({ api: 'clipboardData.setData', line: ln, rawExpr: expr, resolved, deobfuscation: dec });
        allDecodedText.push(resolved, dec.decoded);
        addFinding('critical', 'ClickFix', 'Clipboard Hijack via clipboardData.setData', 'Overrides copy event buffer with attacker command.', 'T1204.004', ln, resolved);
        if (dec.layers && dec.layers.length) {
          addFinding('critical', 'LOLBin', 'Obfuscated Execution Layer Decoded (' + dec.layers[0].name + ')', (dec.flags && dec.flags.length ? 'Flags: ' + dec.flags.join(', ') : 'Encoded command payload unwrapped statically.'), 'T1059.001', ln, dec.decoded.slice(0, 260));
        }
      }

      // Pattern C: document.execCommand('copy') + textarea/input value assignments
      const ecRe = /document\.execCommand\s*\(\s*['"]copy['"]\s*\)/gi;
      while ((m = ecRe.exec(sc.code)) !== null) {
        const ln = sc.line + sc.code.slice(0, m.index).split('\n').length - 1;
        // Look nearby for .value = expr
        const ctx = sc.code.slice(Math.max(0, m.index - 1500), m.index + 200);
        const valM = ctx.match(/\.value\s*=\s*([^;\n]{3,2000})/);
        let resolved = valM ? (resolveJsExpr(valM[1].trim(), varMap, arrMap, 0) || valM[1].trim()) : '(see surrounding staging element)';
        if (valM === null && hiddenContainers.length) resolved = hiddenContainers[0].value;
        const dec = deobfuscateCommand(resolved);
        clickfix.push({ api: "document.execCommand('copy')", line: ln, rawExpr: valM ? valM[1].trim() : 'execCommand copy', resolved, deobfuscation: dec });
        allDecodedText.push(resolved, dec.decoded);
        addFinding('critical', 'ClickFix', "Legacy Clipboard Hijack via execCommand('copy')", 'Uses temporary input/textarea selection to inject command into clipboard.', 'T1204.004', ln, resolved);
        if (dec.layers && dec.layers.length) {
          addFinding('critical', 'LOLBin', 'Obfuscated Execution Layer Decoded (' + dec.layers[0].name + ')', (dec.flags && dec.flags.length ? 'Flags: ' + dec.flags.join(', ') : 'Encoded command payload unwrapped statically.'), 'T1059.001', ln, dec.decoded.slice(0, 260));
        }
      }

      // Pattern D: Direct PowerShell / MSHTA / WSH / ActiveX inside script/HTA
      if (/ActiveXObject\s*\(\s*['"](?:WScript\.Shell|Scripting\.FileSystemObject|MSXML2\.XMLHTTP|ADODB\.Stream)/i.test(sc.code)) {
        addFinding('critical', 'HTA/WSH', 'Windows ActiveXObject Script Execution', 'Direct COM instantiation for shell execution, filesystem writes, or HTTP downloads.', 'T1059.005', sc.line, sc.code.match(/ActiveXObject\([^)]+\)/i)[0]);
      }
      if (/powershell|mshta|certutil|regsvr32|rundll32/i.test(sc.code) && clickfix.length === 0) {
        const dec = deobfuscateCommand(sc.code);
        if (dec.layers.length || (dec.flags && dec.flags.length)) {
          clickfix.push({ api: 'Embedded LOLBin / Script Command', line: sc.line, rawExpr: sc.code.slice(0, 260), resolved: dec.original.slice(0, 1200), deobfuscation: dec });
          allDecodedText.push(dec.decoded);
          addFinding('high', 'LOLBin', 'Obfuscated Execution Command Detected', 'Flags: ' + (dec.flags.join(', ') || 'encoded command'), 'T1059.001', sc.line, dec.decoded.slice(0, 300));
        }
      }
    }

    // --- 10. HTML Smuggling Payload Extraction (Blob / Uint8Array / atob / XOR / hidden containers) ---
    const downloadNameMatch = text.match(/\.download\s*=\s*['"]([^'"]{1,140})['"]/i) ||
                              text.match(/setAttribute\(\s*['"]download['"]\s*,\s*['"]([^'"]{1,140})['"]\s*\)/i) ||
                              text.match(/msSave(?:OrOpen)?Blob\s*\([^,]+,\s*['"]([^'"]{1,140})['"]/i);
    const mimeMatch = text.match(/new\s+Blob\s*\([\s\S]{0,200}?type\s*:\s*['"]([^'"]{3,80})['"]/i);
    const hasBlob = /\bnew\s+Blob\s*\(/i.test(text);
    const hasCreateObjUrl = /URL\.createObjectURL\s*\(/i.test(text);
    const hasMsSave = /msSave(?:OrOpen)?Blob/i.test(text);
    const hasDecomp = /DecompressionStream/i.test(text);
    const hasAtob = /\batob\s*\(/i.test(text);
    const hasXorLoop = /\^|\bcharCodeAt\b/.test(fullScript) && /fromCharCode|Uint8Array|ArrayBuffer/i.test(fullScript);

    if (hasBlob || hasCreateObjUrl || hasMsSave) {
      addFinding('critical', 'Smuggling', 'HTML Smuggling Blob Delivery API',
        'APIs: ' + [hasBlob && 'new Blob()', hasCreateObjUrl && 'URL.createObjectURL()', hasMsSave && 'msSaveOrOpenBlob()', hasDecomp && 'DecompressionStream'].filter(Boolean).join(', ') +
        (downloadNameMatch ? ' → target file: ' + downloadNameMatch[1] : ''),
        'T1027.006', 0, downloadNameMatch ? downloadNameMatch[1] : (mimeMatch ? mimeMatch[1] : 'Blob constructor'));
    }

    // Extract candidate payloads from: (a) byte arrays, (b) atob(...) literals, (c) hidden DOM blobs, (d) large base64 strings
    const rawCandidates = [];
    const seenFingerprints = new Set();
    const pushCandidate = (label, bytes, line, declaredMime, declaredName, extraNote) => {
      if (!bytes || bytes.length < 4) return;
      const fp = bytes.length + ':' + C.sha256Sync(bytes.subarray(0, Math.min(bytes.length, 4096)));
      if (seenFingerprints.has(fp)) return;
      seenFingerprints.add(fp);
      rawCandidates.push({ label, bytes, line: line || 0, declaredMime: declaredMime || '', declaredName: declaredName || '', extraNote: extraNote || '' });
    };

    // (a) Numeric byte array literals: [0x4d, 0x5a, ...] or new Uint8Array([77, 90, ...])
    const arrLitRe = /(?:new\s+(?:Uint8|Int8|Uint8Clamped)Array\s*\(\s*)?\[((?:\s*(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*,){5,}\s*(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*)\]/g;
    let m;
    while ((m = arrLitRe.exec(text)) !== null) {
      const nums = m[1].split(',').map(s => {
        s = s.trim();
        return /^0x/i.test(s) ? parseInt(s, 16) : parseInt(s, 10);
      }).filter(n => n >= 0 && n <= 255);
      if (nums.length >= 6) {
        const ln = text.slice(0, m.index).split('\n').length;
        pushCandidate('Byte Array Literal (Uint8Array)', new Uint8Array(nums), ln, mimeMatch ? mimeMatch[1] : '', downloadNameMatch ? downloadNameMatch[1] : '');
      }
    }

    // (b) Static JS var concatenation inside atob(...)
    for (const sc of scripts) {
      const { map: varMap, arrMap } = extractVarStringMap(sc.code);
      const atobRe = /\batob\s*\(([\s\S]{1,12000}?)\)/g;
      while ((m = atobRe.exec(sc.code)) !== null) {
        const expr = m[1].trim();
        const res = resolveJsExpr(expr, varMap, arrMap, 0);
        if (res && res.length >= 8) {
          const clean = res.replace(/\s+/g, '');
          const bytes = C.base64ToBytes(clean);
          const ln = sc.line + sc.code.slice(0, m.index).split('\n').length - 1;
          if (bytes.length >= 4) {
            pushCandidate('atob() Decoded Payload', bytes, ln, mimeMatch ? mimeMatch[1] : '', downloadNameMatch ? downloadNameMatch[1] : '');
          }
        }
      }
      // Look for literal or variable XOR key integer nearby: ^ 0x42, ^ 66, or const key = 0x42; ... ^ key
      let xorVal = null;
      const xorKeyMatch = sc.code.match(/\^\s*(0x[0-9a-fA-F]{1,2}|\d{1,3})\b/);
      if (xorKeyMatch) {
        xorVal = /^0x/i.test(xorKeyMatch[1]) ? parseInt(xorKeyMatch[1], 16) : parseInt(xorKeyMatch[1], 10);
      } else {
        const xorVarMatch = sc.code.match(/\^\s*([a-zA-Z_$][\w$]*)\b/);
        if (xorVarMatch) {
          const vDef = sc.code.match(new RegExp('\\b(?:var|let|const)\\s+' + xorVarMatch[1] + '\\s*=\\s*(0x[0-9a-fA-F]{1,2}|\\d{1,3})\\b'));
          if (vDef) xorVal = /^0x/i.test(vDef[1]) ? parseInt(vDef[1], 16) : parseInt(vDef[1], 10);
        }
      }
      if (xorVal && xorVal > 0 && xorVal < 256 && rawCandidates.length) {
        const last = rawCandidates[rawCandidates.length - 1];
        const xored = C.xorBytes(last.bytes, [xorVal]);
        pushCandidate('XOR (key 0x' + xorVal.toString(16).padStart(2, '0').toUpperCase() + ') of ' + last.label, xored, sc.line, mimeMatch ? mimeMatch[1] : '', downloadNameMatch ? downloadNameMatch[1] : '', 'Static XOR key detected in script');
      }
    }

    // (c) Hidden DOM containers containing Base64 or Hex blobs
    for (const hc of hiddenContainers) {
      const clean = hc.value.replace(/[\s\r\n]+/g, '');
      if (clean.length >= 24 && /^[A-Za-z0-9+/=_-]+$/.test(clean) && !/^[0-9]+$/.test(clean)) {
        const bytes = C.base64ToBytes(clean);
        if (bytes.length >= 12) pushCandidate('Hidden Container ' + hc.source + ' (Base64)', bytes, hc.line, mimeMatch ? mimeMatch[1] : '', downloadNameMatch ? downloadNameMatch[1] : '');
      }
      if (clean.length >= 32 && /^[0-9a-fA-F]+$/.test(clean) && clean.length % 2 === 0) {
        const bytes = C.hexToBytes(clean);
        if (bytes.length >= 12) pushCandidate('Hidden Container ' + hc.source + ' (Hex)', bytes, hc.line, mimeMatch ? mimeMatch[1] : '', downloadNameMatch ? downloadNameMatch[1] : '');
      }
    }

    // (d) Any large inline Base64 literal not already captured (skip raster images already noted)
    const b64LitRe = /["']([A-Za-z0-9+/]{48,}={0,2})["']/g;
    while ((m = b64LitRe.exec(text)) !== null) {
      const prefix = text.slice(Math.max(0, m.index - 40), m.index);
      if (/data:image\/(?:png|jpe?g|gif|webp|bmp);base64,/i.test(prefix)) continue;
      if (/data:(?:text\/html|image\/svg\+xml)/i.test(prefix)) continue;
      const bytes = C.base64ToBytes(m[1]);
      if (bytes.length >= 24) {
        const ln = text.slice(0, m.index).split('\n').length;
        pushCandidate('Inline Base64 Literal', bytes, ln, mimeMatch ? mimeMatch[1] : '', downloadNameMatch ? downloadNameMatch[1] : '');
      }
    }

    // Inspect each smuggled candidate: magic bytes, entropy, SHA-256/SHA-1/MD5, XOR brute-force
    for (const cand of rawCandidates.slice(0, 12)) {
      const magic = C.detectMagic(cand.bytes);
      const entropy = C.shannonEntropy(cand.bytes);
      const sha256 = await C.sha256Hex(cand.bytes);
      const sha1 = C.sha1Sync(cand.bytes);
      const md5 = C.md5Sync(cand.bytes);
      const xorHits = (magic.ext === 'bin' || (hasXorLoop && magic.ext === 'txt')) ? C.xorBruteForce(cand.bytes) : [];
      const textPreview = C.printableRatio(cand.bytes) > 0.72 ? C.asciiSample(cand.bytes, 1200)
                        : C.utf16leLikely(cand.bytes) ? C.decodeUtf16le(cand.bytes).slice(0, 1200) : '';
      if (textPreview) allDecodedText.push(textPreview);

      const entry = {
        label: cand.label,
        line: cand.line,
        size: cand.bytes.length,
        sizeLabel: C.formatBytes(cand.bytes.length),
        magic,
        entropy,
        sha256,
        sha1,
        md5,
        declaredMime: cand.declaredMime,
        declaredName: cand.declaredName,
        mimeMismatch: !!(cand.declaredMime && magic.mime && cand.declaredMime !== magic.mime && magic.ext !== 'bin'),
        xorCandidates: xorHits,
        hexDump: C.hexDump(cand.bytes, 256),
        textPreview,
        bytes: cand.bytes,
        extraNote: cand.extraNote
      };
      smuggled.push(entry);

      if (['exe/dll', 'iso', 'lnk', 'hta', 'one', 'chm', 'vhd', 'vhdx', 'elf', 'macho', 'zip', 'rar', '7z', 'cab', 'msi/doc'].includes(magic.ext)) {
        addFinding('critical', 'Smuggling', 'Extracted Binary Payload: ' + magic.name,
          'Size: ' + entry.sizeLabel + ' • Entropy: ' + entropy + ' • SHA-256: ' + sha256.slice(0, 16) + '…',
          'T1027.006', cand.line, cand.declaredName || magic.ext);
      } else if (xorHits.length && xorHits[0].score >= 85) {
        addFinding('high', 'Obfuscation', 'Probable Single-Byte XOR Payload (' + xorHits[0].keyHex + ')',
          'XOR with ' + xorHits[0].keyHex + ' yields ' + xorHits[0].magic.name + ' (score ' + xorHits[0].score + ').',
          'T1140', cand.line, xorHits[0].preview);
      }
      if (entry.mimeMismatch) {
        addFinding('high', 'Smuggling', 'Declared MIME vs Magic-Byte Mismatch',
          'Declared "' + entry.declaredMime + '" but actual bytes match ' + magic.name + '.',
          'T1036.008', cand.line, entry.declaredName);
      }
    }

    // --- 11. Aggregate Risk Score (0-100) ---
    const sevWeight = { critical: 28, high: 16, medium: 8, low: 3, info: 0 };
    let rawScore = 0;
    const seenCat = {};
    for (const f of findings) {
      const k = f.category + ':' + f.title;
      seenCat[k] = (seenCat[k] || 0) + 1;
      if (seenCat[k] <= 2) rawScore += sevWeight[f.severity] || 0;
      else rawScore += 2;
    }
    if (hasAtob && (hasBlob || hasCreateObjUrl)) rawScore += 10;
    if (hasXorLoop) rawScore += 10;
    const riskScore = Math.min(100, rawScore);
    const verdict = riskScore >= 75 ? 'CRITICAL' : riskScore >= 45 ? 'HIGH' : riskScore >= 20 ? 'MEDIUM' : riskScore > 0 ? 'LOW' : 'CLEAN';

    // --- 12. IOC Aggregation ---
    const iocs = C.extractIOCs(allDecodedText.join('\n'));
    for (const p of smuggled) {
      if (!iocs.sha256s.includes(p.sha256)) iocs.sha256s.push(p.sha256);
    }

    // --- 13. Auto-Generated YARA Rule ---
    const safeName = filename.replace(/[^a-zA-Z0-9_]/g, '_').replace(/^(\d)/, 's_$1').slice(0, 32) || 'sample';
    const yaraStrings = [];
    if (clickfix.length) yaraStrings.push('$cf1 = "clipboard.writeText" nocase', '$cf2 = "execCommand" nocase');
    if (hasBlob) yaraStrings.push('$sm1 = "new Blob(" nocase', '$sm2 = "createObjectURL" nocase');
    if (hasAtob) yaraStrings.push('$enc1 = "atob(" nocase');
    if (svgFindings.some(s => s.kind.includes('foreignObject'))) yaraStrings.push('$svg1 = "<foreignObject" nocase');
    if (svgFindings.some(s => s.kind.includes('<script>'))) yaraStrings.push('$svg2 = "<script" nocase');
    if (svgFindings.some(s => s.kind.includes('data:'))) yaraStrings.push('$svg3 = "data:text/html;base64" nocase');
    if (hasHtaTag) yaraStrings.push('$hta1 = "HTA:APPLICATION" nocase');
    iocs.domains.slice(0, 3).forEach((d, idx) => yaraStrings.push('$dom' + (idx + 1) + ' = "' + d.replace(/"/g, '\\"') + '" nocase'));
    if (!yaraStrings.length) yaraStrings.push('$gen1 = "' + inputType.toLowerCase() + '" nocase');

    const yaraRule = [
      'rule Lureflint_' + safeName + ' {',
      '  meta:',
      '    description = "Auto-generated static lure detection rule (' + inputType + ')"',
      '    generated_by = "Lureflint Static Lure Dissector"',
      '    risk_score = ' + riskScore,
      '    artifact_sha256 = "' + (await C.sha256Hex(text)) + '"',
      '    verdict = "' + verdict + '"',
      '  strings:',
      ...yaraStrings.map(s => '    ' + s),
      '  condition:',
      '    filesize < 5MB and ' + (yaraStrings.length >= 2 ? '2 of them' : 'any of them'),
      '}'
    ].join('\n');

    const artifactSha256 = await C.sha256Hex(text);
    const artifactMd5 = C.md5Sync(text);
    const elapsedMs = Math.round(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0) * 10) / 10;

    return {
      meta: {
        filename,
        inputType,
        size: text.length,
        sizeLabel: C.formatBytes(text.length),
        lines: text.split('\n').length,
        artifactSha256,
        artifactMd5,
        entropy: C.shannonEntropy(new TextEncoder().encode(text)),
        elapsedMs,
        analyzedAt: new Date().toISOString()
      },
      riskScore,
      verdict,
      findings,
      clickfix,
      lureHits,
      svgFindings,
      decodedDataUris,
      qrResults,
      smuggled,
      externalLinks,
      scripts,
      nestedAnalyses,
      iocs,
      beautified: beautifyCode(fullScript || text),
      yaraRule,
      raw: text
    };
  }

  function toMarkdownReport(res) {
    const lines = [
      '# Lureflint Static Analysis Report',
      '',
      '- **File:** `' + res.meta.filename + '` (' + res.meta.inputType + ', ' + res.meta.sizeLabel + ')',
      '- **Verdict:** **' + res.verdict + '** (Risk Score: **' + res.riskScore + '/100**)',
      '- **SHA-256:** `' + res.meta.artifactSha256 + '`',
      '- **MD5:** `' + res.meta.artifactMd5 + '`',
      '- **Entropy:** ' + res.meta.entropy,
      ''
    ];
    if (res.findings.length) {
      lines.push('## Key Findings (' + res.findings.length + ')', '');
      lines.push('| Severity | Category | Title | MITRE | Line |', '|---|---|---|---|---|');
      for (const f of res.findings) {
        lines.push('| ' + f.severity.toUpperCase() + ' | ' + f.category + ' | ' + f.title + ' | ' + (f.mitre || '-') + ' | ' + (f.line || '-') + ' |');
      }
      lines.push('');
    }
    if (res.clickfix.length) {
      lines.push('## ClickFix / Clipboard Payloads', '');
      for (const cf of res.clickfix) {
        lines.push('### ' + cf.api + ' (line ' + cf.line + ')', '```text', C.defang(cf.resolved), '```');
        if (cf.deobfuscation && cf.deobfuscation.layers.length) {
          lines.push('**Decoded:**', '```text', C.defang(cf.deobfuscation.decoded), '```');
        }
      }
      lines.push('');
    }
    if (res.qrResults.length) {
      lines.push('## Decoded QR Payloads', '');
      for (const q of res.qrResults) {
        lines.push('- `' + C.defang(q.text) + '` (v' + q.version + ', EC-' + q.ecLevel + ', ' + (q.source || 'qr') + ')');
      }
      lines.push('');
    }
    if (res.smuggled.length) {
      lines.push('## Smuggled Blobs & Extracted Payloads', '');
      for (const p of res.smuggled) {
        lines.push('- **' + p.label + '** — `' + p.magic.name + '` (' + p.sizeLabel + ', Entropy ' + p.entropy + ') • SHA-256: `' + p.sha256 + '`');
      }
      lines.push('');
    }
    lines.push('## Defanged IOCs', '');
    const addList = (label, arr) => {
      if (arr && arr.length) {
        lines.push('**' + label + ':**');
        arr.slice(0, 30).forEach(v => lines.push('- `' + C.defang(v) + '`'));
        lines.push('');
      }
    };
    addList('URLs', res.iocs.urls);
    addList('Domains', res.iocs.domains);
    addList('IPv4', res.iocs.ipv4);
    addList('LOLBins', res.iocs.lolbins);
    addList('Hashes (SHA-256)', res.iocs.sha256s);
    lines.push('## Auto-Generated YARA Rule', '```yara', res.yaraRule, '```');
    return lines.join('\n');
  }

  function toCsvIOCs(res) {
    const rows = [['type', 'value_defanged', 'value_raw']];
    const push = (t, arr) => (arr || []).forEach(v => rows.push([t, C.defang(v), v]));
    push('url', res.iocs.urls);
    push('domain', res.iocs.domains);
    push('ipv4', res.iocs.ipv4);
    push('email', res.iocs.emails);
    push('registry', res.iocs.regKeys);
    push('path', res.iocs.filePaths);
    push('lolbin', res.iocs.lolbins);
    push('sha256', res.iocs.sha256s);
    return rows.map(r => r.map(x => '"' + String(x).replace(/"/g, '""') + '"').join(',')).join('\n');
  }

  function toJsonReport(res) {
    const clone = Object.assign({}, res, {
      smuggled: res.smuggled.map(s => {
        const copy = Object.assign({}, s);
        delete copy.bytes;
        return copy;
      }),
      raw: undefined
    });
    return JSON.stringify(clone, null, 2);
  }

  root.LureDissector = {
    analyze,
    tokenizeMarkup,
    deobfuscateCommand,
    beautifyCode,
    detectInputType,
    toMarkdownReport,
    toCsvIOCs,
    toJsonReport
  };
})(typeof window !== 'undefined' ? window : globalThis);
