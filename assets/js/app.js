/* Lureflint UI Controller — Strictly XSS-safe rendering (zero innerHTML of untrusted input) */
(function () {
  'use strict';

  const C = window.LureCrypto;
  const D = window.LureDissector;
  let lastResult = null;
  let currentFilename = 'pasted-lure.txt';

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toast(msg) {
    let el = document.getElementById('lf-toast');
    if (!el) {
      el = document.createElement('div');
      el.id = 'lf-toast';
      el.className = 'lf-toast';
      el.setAttribute('role', 'status');
      el.setAttribute('aria-live', 'polite');
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.remove('show'), 2200);
  }

  function copyText(text, label) {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => toast((label || 'Copied') + ' to clipboard')).catch(() => fallbackCopy(text, label));
    } else {
      fallbackCopy(text, label);
    }
  }
  function fallbackCopy(text, label) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); toast((label || 'Copied') + ' to clipboard'); } catch (_) { toast('Copy blocked by browser'); }
    document.body.removeChild(ta);
  }

  function downloadFile(content, filename, mime) {
    const blob = content instanceof Uint8Array
      ? new Blob([content], { type: mime || 'application/octet-stream' })
      : new Blob([content], { type: mime || 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(url); document.body.removeChild(a); }, 400);
  }

  // --- Theme toggle ---
  function initTheme() {
    const saved = localStorage.getItem('lf-theme');
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.setAttribute('data-theme', saved);
    }
    const btn = document.getElementById('theme-toggle');
    if (!btn) return;
    const syncIcon = () => {
      const isLight = document.documentElement.getAttribute('data-theme') === 'light';
      btn.setAttribute('aria-label', isLight ? 'Switch to dark mode' : 'Switch to light mode');
      btn.innerHTML = isLight
        ? '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>'
        : '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>';
    };
    syncIcon();
    btn.addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', cur);
      localStorage.setItem('lf-theme', cur);
      syncIcon();
    });
  }

  // --- Mobile Menu ---
  function initMobileNav() {
    const toggle = document.getElementById('menu-toggle');
    const drawer = document.getElementById('mobile-nav');
    if (!toggle || !drawer) return;
    toggle.addEventListener('click', () => {
      const open = drawer.classList.toggle('open');
      toggle.setAttribute('aria-expanded', String(open));
    });
    drawer.querySelectorAll('a').forEach(a => a.addEventListener('click', () => {
      drawer.classList.remove('open');
      toggle.setAttribute('aria-expanded', 'false');
    }));
  }

  // --- Circular Percentage Scroll-to-Top Button ---
  function initScrollTop() {
    const btn = document.getElementById('scroll-top-btn');
    if (!btn) return;
    const ring = btn.querySelector('.ring-fill');
    const pctEl = btn.querySelector('.scroll-pct');
    const r = 25;
    const circ = 2 * Math.PI * r;
    ring.style.strokeDasharray = String(circ);
    ring.style.strokeDashoffset = String(circ);

    let ticking = false;
    function update() {
      const scrollTop = window.scrollY || document.documentElement.scrollTop || 0;
      const docHeight = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      const pct = Math.max(0, Math.min(100, Math.round((scrollTop / docHeight) * 100)));
      ring.style.strokeDashoffset = String(circ - (pct / 100) * circ);
      if (pctEl) pctEl.textContent = pct + '%';
      btn.setAttribute('aria-label', 'Back to top (' + pct + '% scrolled)');
      if (scrollTop > 140) btn.classList.add('visible');
      else btn.classList.remove('visible');
      ticking = false;
    }

    window.addEventListener('scroll', () => {
      if (!ticking) { window.requestAnimationFrame(update); ticking = true; }
    }, { passive: true });
    window.addEventListener('resize', update, { passive: true });
    btn.addEventListener('click', () => window.scrollTo({ top: 0, behavior: 'smooth' }));
    update();
  }

  // --- Copy buttons inside static guide pages ---
  function initStaticCopyButtons() {
    document.querySelectorAll('[data-copy-target]').forEach(btn => {
      btn.addEventListener('click', () => {
        const id = btn.getAttribute('data-copy-target');
        const el = document.getElementById(id);
        if (el) copyText(el.textContent, 'Snippet copied');
      });
    });
  }

  // --- Guide Hub Client-Side Filter (on /guides/ pages) ---
  function initGuideSearch() {
    const input = document.getElementById('guide-search');
    const grid = document.getElementById('guide-grid');
    const countEl = document.getElementById('guide-count');
    if (!input || !grid) return;

    let fullIndex = null;
    const cards = Array.from(grid.querySelectorAll('.guide-card'));
    const indexUrl = input.getAttribute('data-index-url');
    const relPrefix = input.getAttribute('data-rel') || '';

    async function loadIndex() {
      if (fullIndex || !indexUrl) return fullIndex;
      try {
        const r = await fetch(indexUrl);
        if (r.ok) fullIndex = await r.json();
      } catch (_) { fullIndex = null; }
      return fullIndex;
    }

    let timer = null;
    input.addEventListener('input', () => {
      clearTimeout(timer);
      timer = setTimeout(async () => {
        const q = input.value.trim().toLowerCase();
        if (!q) {
          cards.forEach(c => { c.style.display = ''; });
          const dyn = document.getElementById('guide-search-results');
          if (dyn) dyn.style.display = 'none';
          grid.style.display = '';
          if (countEl) countEl.textContent = countEl.getAttribute('data-total') || '';
          return;
        }
        const idx = await loadIndex();
        if (idx && Array.isArray(idx)) {
          const hits = idx.filter(item =>
            (item.t + ' ' + item.d + ' ' + item.c + ' ' + (item.m || '')).toLowerCase().includes(q)
          ).slice(0, 60);
          let dyn = document.getElementById('guide-search-results');
          if (!dyn) {
            dyn = document.createElement('div');
            dyn.id = 'guide-search-results';
            dyn.className = 'grid-3';
            grid.parentNode.insertBefore(dyn, grid);
          }
          grid.style.display = 'none';
          dyn.style.display = 'grid';
          dyn.innerHTML = hits.length ? hits.map(item =>
            '<article class="card">' +
              '<div class="pill pill-cyan" style="align-self:flex-start;margin-bottom:10px">' + esc(item.cn) + '</div>' +
              '<h3><a href="' + esc(relPrefix + item.u) + '" style="color:inherit">' + esc(item.t) + '</a></h3>' +
              '<p>' + esc(item.d) + '</p>' +
              '<div class="card-meta"><span>' + esc(item.m || 'Guide') + '</span><span>Read →</span></div>' +
            '</article>'
          ).join('') : '<div class="results-empty" style="grid-column:1/-1">No guides matched "' + esc(q) + '". Try keywords like ClickFix, SVG, foreignObject, XOR, ISO, MSHTA, or YARA.</div>';
          if (countEl) countEl.textContent = hits.length + ' matching guides';
        } else {
          let vis = 0;
          cards.forEach(c => {
            const match = c.textContent.toLowerCase().includes(q);
            c.style.display = match ? '' : 'none';
            if (match) vis++;
          });
          if (countEl) countEl.textContent = vis + ' matching on this page';
        }
      }, 150);
    });
  }

  // --- Render Dissector Results (100% escaped) ---
  function renderResults(res) {
    const out = document.getElementById('results-shell');
    if (!out) return;
    lastResult = res;

    const vColor = res.verdict === 'CRITICAL' ? '#f43f5e'
                 : res.verdict === 'HIGH' ? '#f59e0b'
                 : res.verdict === 'MEDIUM' ? '#818cf8'
                 : res.verdict === 'LOW' ? '#10b981' : '#22d3ee';
    const vBg = res.verdict === 'CRITICAL' ? 'var(--rose-dim)'
              : res.verdict === 'HIGH' ? 'var(--amber-dim)'
              : res.verdict === 'MEDIUM' ? 'rgba(129,140,248,0.14)'
              : 'var(--emerald-dim)';
    const rc = 2 * Math.PI * 46;
    const offset = rc - (res.riskScore / 100) * rc;

    const iocTotal = res.iocs.urls.length + res.iocs.domains.length + res.iocs.ipv4.length +
                     res.iocs.emails.length + res.iocs.regKeys.length + res.iocs.filePaths.length + res.iocs.sha256s.length;

    const html = [];
    html.push('<div class="summary-grid">');
    html.push(
      '<div class="score-card">' +
        '<div class="score-ring">' +
          '<svg viewBox="0 0 112 112"><circle cx="56" cy="56" r="46" fill="none" stroke="var(--border)" stroke-width="9"/>' +
          '<circle cx="56" cy="56" r="46" fill="none" stroke="' + vColor + '" stroke-width="9" stroke-linecap="round" stroke-dasharray="' + rc + '" stroke-dashoffset="' + offset + '"/></svg>' +
          '<div class="score-val" style="color:' + vColor + '">' + res.riskScore + '<small>/100 RISK</small></div>' +
        '</div>' +
        '<span class="verdict-label" style="color:' + vColor + ';background:' + vBg + '">' + esc(res.verdict) + '</span>' +
      '</div>'
    );
    html.push('<div class="kpi-grid">');
    const kpis = [
      ['Artifact Type', res.meta.inputType, res.meta.sizeLabel + ' • ' + res.meta.lines + ' lines'],
      ['ClickFix / Cmds', res.clickfix.length, res.lureHits.length ? res.lureHits.length + ' lure cues' : 'No fake-CAPTCHA cues'],
      ['SVG / QR Hits', res.svgFindings.length + res.qrResults.length, res.qrResults.length + ' QR decoded locally'],
      ['Smuggled Blobs', res.smuggled.length, res.smuggled[0] ? res.smuggled[0].magic.ext.toUpperCase() + ' • H=' + res.smuggled[0].entropy : 'None detected'],
      ['Artifact SHA-256', res.meta.artifactSha256.slice(0, 12) + '…', 'Entropy ' + res.meta.entropy + ' bits/byte'],
      ['Total Findings', res.findings.length, res.findings.filter(f => f.severity === 'critical').length + ' critical'],
      ['Extracted IOCs', iocTotal, res.iocs.lolbins.length + ' LOLBins flagged'],
      ['Parse Time', res.meta.elapsedMs + ' ms', '100% offline • inert']
    ];
    for (const [lbl, val, sub] of kpis) {
      html.push('<div class="kpi-card"><div class="kpi-label">' + esc(lbl) + '</div><div class="kpi-value">' + esc(val) + '</div><div class="kpi-sub" title="' + esc(sub) + '">' + esc(sub) + '</div></div>');
    }
    html.push('</div></div>');

    // Export toolbar
    html.push(
      '<div class="export-bar">' +
        '<div class="controls-left">' +
          '<button type="button" class="btn btn-sm btn-secondary" id="exp-copy-md">Copy SOC Markdown</button>' +
          '<button type="button" class="btn btn-sm btn-secondary" id="exp-copy-sha">Copy SHA-256</button>' +
          '<button type="button" class="btn btn-sm btn-secondary" id="exp-dl-json">Download JSON</button>' +
          '<button type="button" class="btn btn-sm btn-secondary" id="exp-dl-csv">Export IOC CSV</button>' +
          '<button type="button" class="btn btn-sm btn-ghost" id="exp-dl-yara">Download YARA</button>' +
        '</div>' +
        '<span class="file-meta">Zero execution • Safe escaped view</span>' +
      '</div>'
    );

    // Tabs
    const tabs = [
      ['overview', 'Findings', res.findings.length],
      ['clickfix', 'ClickFix & Cmds', res.clickfix.length],
      ['svg', 'SVG & QR', res.svgFindings.length + res.qrResults.length + res.decodedDataUris.length],
      ['blobs', 'Smuggled Blobs', res.smuggled.length],
      ['iocs', 'Defanged IOCs', iocTotal],
      ['beautified', 'Beautified Code', ''],
      ['yara', 'YARA / Report', '']
    ];
    html.push('<div class="tabs" role="tablist">');
    tabs.forEach(([id, lbl, cnt], i) => {
      html.push('<button type="button" role="tab" aria-selected="' + (i === 0) + '" class="tab-btn' + (i === 0 ? ' active' : '') + '" data-tab="' + id + '">' + esc(lbl) + (cnt !== '' ? ' <span class="tab-count">' + cnt + '</span>' : '') + '</button>');
    });
    html.push('</div>');

    // Panel: Overview Findings
    html.push('<div class="tab-panel active" id="tab-overview">');
    if (res.findings.length) {
      for (const f of res.findings) {
        html.push(
          '<div class="finding-card sev-' + esc(f.severity) + '">' +
            '<div class="finding-head">' +
              '<span class="finding-title">' + esc(f.title) + '</span>' +
              '<div class="finding-meta">' +
                '<span class="pill pill-' + (f.severity === 'critical' ? 'crit' : f.severity === 'high' ? 'warn' : 'cyan') + '">' + esc(f.severity.toUpperCase()) + '</span>' +
                '<span class="pill">' + esc(f.category) + '</span>' +
                (f.mitre ? '<span class="pill">' + esc(f.mitre) + '</span>' : '') +
                (f.line ? '<span class="pill">L' + f.line + '</span>' : '') +
              '</div>' +
            '</div>' +
            '<p style="margin:0;color:var(--text-secondary);font-size:0.9rem">' + esc(f.detail) + '</p>' +
            (f.evidence ? '<pre class="code-block" style="margin-top:8px;font-size:0.78rem">' + esc(C.defang(f.evidence)) + '</pre>' : '') +
          '</div>'
        );
      }
    } else {
      html.push('<div class="results-empty">No high-risk smuggling, ClickFix, or SVG execution indicators detected in static analysis. Verify obfuscated external resources manually if suspicious.</div>');
    }
    html.push('</div>');

    // Panel: ClickFix & Decoded Commands
    html.push('<div class="tab-panel" id="tab-clickfix">');
    if (res.lureHits.length) {
      html.push('<div class="notice notice-warn"><strong>Social-Engineering Lure Cues:</strong> ' + res.lureHits.map(esc).join(' • ') + '</div>');
    }
    if (res.clickfix.length) {
      res.clickfix.forEach((cf, i) => {
        html.push(
          '<div class="finding-card sev-critical">' +
            '<div class="finding-head"><span class="finding-title">' + esc(cf.api) + '</span><span class="pill">Line ' + cf.line + '</span></div>' +
            '<div class="code-header"><span>Extracted Clipboard / Command Payload (defanged preview)</span><button type="button" class="btn btn-sm btn-ghost copy-inline" data-idx="cf-raw-' + i + '">Copy Defanged</button></div>' +
            '<pre class="code-block" id="cf-raw-' + i + '">' + esc(C.defang(cf.resolved)) + '</pre>'
        );
        if (cf.deobfuscation && cf.deobfuscation.layers.length) {
          for (const lay of cf.deobfuscation.layers) {
            html.push('<div class="code-header"><span>↳ ' + esc(lay.name) + '</span></div><pre class="code-block">' + esc(C.defang(lay.value)) + '</pre>');
          }
        }
        if (cf.deobfuscation && cf.deobfuscation.flags && cf.deobfuscation.flags.length) {
          html.push('<div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px">' + cf.deobfuscation.flags.map(fl => '<span class="pill pill-warn">' + esc(fl) + '</span>').join('') + '</div>');
        }
        html.push('</div>');
      });
    } else {
      html.push('<div class="results-empty">No <code>clipboard.writeText</code>, <code>execCommand("copy")</code>, or obfuscated PowerShell/MSHTA commands detected.</div>');
    }
    html.push('</div>');

    // Panel: SVG & QR
    html.push('<div class="tab-panel" id="tab-svg">');
    if (res.qrResults.length) {
      html.push('<h3>Decoded QR Codes (100% Local Pure-JS)</h3>');
      for (const q of res.qrResults) {
        html.push(
          '<div class="finding-card sev-high">' +
            '<div class="finding-head"><span class="finding-title">QR Code Payload Decoded</span>' +
            '<div class="finding-meta"><span class="pill pill-cyan">v' + esc(q.version) + ' • EC-' + esc(q.ecLevel) + '</span><span class="pill">' + esc(q.source || 'qr') + '</span></div></div>' +
            '<pre class="code-block">' + esc(C.defang(q.text)) + '</pre>' +
          '</div>'
        );
      }
    }
    if (res.decodedDataUris.length) {
      html.push('<h3>Decoded Weaponized data: URI Payloads</h3>');
      for (const du of res.decodedDataUris) {
        html.push(
          '<div class="finding-card sev-critical">' +
            '<div class="finding-head"><span class="finding-title">' + esc(du.attr) + '</span><span class="pill">Line ' + du.line + '</span></div>' +
            '<pre class="code-block">' + esc(C.defang((du.decoded || '').slice(0, 2500))) + '</pre>' +
          '</div>'
        );
      }
    }
    if (res.svgFindings.length) {
      html.push('<h3>SVG Elements, Handlers &amp; References</h3>');
      html.push('<div class="table-wrap"><table><thead><tr><th>Kind</th><th>Line</th><th>Severity</th><th>Snippet / Detail</th></tr></thead><tbody>');
      for (const sf of res.svgFindings) {
        html.push('<tr><td><strong>' + esc(sf.kind) + '</strong></td><td>' + (sf.line || '-') + '</td><td><span class="pill pill-' + (sf.severity === 'critical' ? 'crit' : 'warn') + '">' + esc(sf.severity.toUpperCase()) + '</span></td><td><code>' + esc(sf.snippet) + '</code><br><small style="color:var(--text-muted)">' + esc(sf.detail) + '</small></td></tr>');
      }
      html.push('</tbody></table></div>');
    }
    if (res.nestedAnalyses.length) {
      html.push('<h3>Recursive Sub-Artifact Dissection</h3>');
      for (const na of res.nestedAnalyses) {
        html.push('<div class="finding-card sev-medium"><strong>' + esc(na.label) + '</strong> — Risk Score: ' + na.analysis.riskScore + '/100 (' + esc(na.analysis.verdict) + ') • Findings: ' + na.analysis.findings.length + ' • IOCs: ' + (na.analysis.iocs.urls.length + na.analysis.iocs.domains.length) + '</div>');
      }
    }
    if (!res.qrResults.length && !res.svgFindings.length && !res.decodedDataUris.length) {
      html.push('<div class="results-empty">No weaponized SVG tags, inline handlers, <code>data:text/html;base64</code> URIs, or QR codes detected.</div>');
    }
    html.push('</div>');

    // Panel: Smuggled Blobs
    html.push('<div class="tab-panel" id="tab-blobs">');
    if (res.smuggled.length) {
      res.smuggled.forEach((p, i) => {
        html.push(
          '<div class="finding-card sev-' + (p.magic.risk === 'critical' ? 'critical' : 'high') + '">' +
            '<div class="finding-head">' +
              '<span class="finding-title">' + esc(p.label) + '</span>' +
              '<div class="finding-meta">' +
                '<span class="pill pill-cyan">' + esc(p.magic.name) + '</span>' +
                '<span class="pill">' + esc(p.sizeLabel) + '</span>' +
                '<span class="pill">Entropy ' + esc(p.entropy) + '</span>' +
                '<button type="button" class="btn btn-sm btn-secondary dl-blob-btn" data-blob-idx="' + i + '">Download .bin.defanged</button>' +
              '</div>' +
            '</div>' +
            '<div class="table-wrap"><table><tbody>' +
              '<tr><th>SHA-256</th><td><code>' + esc(p.sha256) + '</code></td></tr>' +
              '<tr><th>SHA-1</th><td><code>' + esc(p.sha1) + '</code></td></tr>' +
              '<tr><th>MD5</th><td><code>' + esc(p.md5) + '</code></td></tr>' +
              (p.declaredName ? '<tr><th>Declared Download Name</th><td><code>' + esc(p.declaredName) + '</code></td></tr>' : '') +
              (p.declaredMime ? '<tr><th>Declared MIME</th><td><code>' + esc(p.declaredMime) + (p.mimeMismatch ? ' (MISMATCH!)' : '') + '</code></td></tr>' : '') +
            '</tbody></table></div>'
        );
        if (p.xorCandidates && p.xorCandidates.length) {
          html.push('<div class="notice notice-warn"><strong>Auto XOR Brute-Force Candidates:</strong></div>');
          html.push('<div class="table-wrap"><table><thead><tr><th>Key</th><th>Score</th><th>Detected Magic</th><th>ASCII Preview</th><th>Action</th></tr></thead><tbody>');
          p.xorCandidates.forEach((xc, xi) => {
            html.push('<tr><td><code>' + esc(xc.keyHex) + '</code></td><td>' + xc.score + '</td><td>' + esc(xc.magic.name) + '</td><td><code>' + esc(xc.preview.slice(0, 70)) + '</code></td><td><button type="button" class="btn btn-sm btn-primary dl-xor-btn" data-blob-idx="' + i + '" data-xor-key="' + xc.key + '">Save XORed .bin.defanged</button></td></tr>');
          });
          html.push('</tbody></table></div>');
        }
        if (p.textPreview) {
          html.push('<div class="code-header"><span>Decoded Text Preview (defanged)</span></div><pre class="code-block">' + esc(C.defang(p.textPreview)) + '</pre>');
        }
        html.push('<div class="code-header"><span>Hex Dump (first 256 bytes)</span></div><pre class="code-block nowrap">' + esc(p.hexDump) + '</pre>');
        html.push('</div>');
      });
    } else {
      html.push('<div class="results-empty">No smuggled <code>Blob</code>, <code>Uint8Array</code>, <code>atob()</code>, or hidden container payloads found.</div>');
    }
    html.push('</div>');

    // Panel: IOCs
    html.push('<div class="tab-panel" id="tab-iocs">');
    const iocGroups = [
      ['Defanged URLs', res.iocs.urls],
      ['Domains', res.iocs.domains],
      ['IPv4 Addresses', res.iocs.ipv4],
      ['LOLBins & PowerShell Keywords', res.iocs.lolbins],
      ['Emails', res.iocs.emails],
      ['Registry Keys', res.iocs.regKeys],
      ['File Paths', res.iocs.filePaths],
      ['SHA-256 Hashes', res.iocs.sha256s],
      ['MD5 Hashes', res.iocs.md5s]
    ];
    let anyIoc = false;
    html.push('<div class="table-wrap"><table><thead><tr><th>Type</th><th>Defanged Value</th></tr></thead><tbody>');
    for (const [label, arr] of iocGroups) {
      if (!arr || !arr.length) continue;
      anyIoc = true;
      for (const v of arr.slice(0, 80)) {
        const display = label.includes('Hash') || label.includes('LOLBin') ? v : C.defang(v);
        html.push('<tr><td><strong>' + esc(label) + '</strong></td><td><code>' + esc(display) + '</code></td></tr>');
      }
    }
    html.push('</tbody></table></div>');
    if (!anyIoc) html.push('<div class="results-empty">No network, host, or hash IOCs extracted.</div>');
    html.push('</div>');

    // Panel: Beautified code
    html.push('<div class="tab-panel" id="tab-beautified">');
    html.push('<div class="code-header"><span>Beautified Inert Script / Source</span><button type="button" class="btn btn-sm btn-ghost" id="copy-beautified">Copy Code</button></div>');
    html.push('<pre class="code-block nowrap" id="beautified-pre">' + esc(res.beautified.slice(0, 80000)) + '</pre>');
    html.push('</div>');

    // Panel: YARA & Markdown Report
    html.push('<div class="tab-panel" id="tab-yara">');
    html.push('<div class="code-header"><span>Auto-Generated YARA Rule</span><button type="button" class="btn btn-sm btn-ghost" id="copy-yara">Copy YARA</button></div>');
    html.push('<pre class="code-block nowrap">' + esc(res.yaraRule) + '</pre>');
    html.push('<div class="code-header"><span>Full Markdown SOC Ticket Summary</span><button type="button" class="btn btn-sm btn-ghost" id="copy-md-full">Copy Markdown</button></div>');
    html.push('<pre class="code-block">' + esc(D.toMarkdownReport(res)) + '</pre>');
    html.push('</div>');

    out.innerHTML = html.join('');

    // Wire tab switching
    out.querySelectorAll('.tab-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const id = btn.getAttribute('data-tab');
        out.querySelectorAll('.tab-btn').forEach(b => { b.classList.remove('active'); b.setAttribute('aria-selected', 'false'); });
        out.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
        btn.classList.add('active');
        btn.setAttribute('aria-selected', 'true');
        const panel = document.getElementById('tab-' + id);
        if (panel) panel.classList.add('active');
      });
    });

    // Wire export & download actions
    const byId = id => document.getElementById(id);
    if (byId('exp-copy-md')) byId('exp-copy-md').addEventListener('click', () => copyText(D.toMarkdownReport(res), 'Markdown report'));
    if (byId('exp-copy-sha')) byId('exp-copy-sha').addEventListener('click', () => copyText(res.meta.artifactSha256, 'SHA-256'));
    if (byId('exp-dl-json')) byId('exp-dl-json').addEventListener('click', () => downloadFile(D.toJsonReport(res), 'lureflint-report.json', 'application/json'));
    if (byId('exp-dl-csv')) byId('exp-dl-csv').addEventListener('click', () => downloadFile(D.toCsvIOCs(res), 'lureflint-iocs.csv', 'text/csv'));
    if (byId('exp-dl-yara')) byId('exp-dl-yara').addEventListener('click', () => downloadFile(res.yaraRule, 'lureflint-rule.yar', 'text/plain'));
    if (byId('copy-yara')) byId('copy-yara').addEventListener('click', () => copyText(res.yaraRule, 'YARA rule'));
    if (byId('copy-md-full')) byId('copy-md-full').addEventListener('click', () => copyText(D.toMarkdownReport(res), 'Markdown report'));
    if (byId('copy-beautified')) byId('copy-beautified').addEventListener('click', () => copyText(res.beautified, 'Beautified code'));

    out.querySelectorAll('.copy-inline').forEach(btn => {
      btn.addEventListener('click', () => {
        const el = document.getElementById(btn.getAttribute('data-idx'));
        if (el) copyText(el.textContent, 'Defanged payload');
      });
    });
    out.querySelectorAll('.dl-blob-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const p = res.smuggled[parseInt(btn.getAttribute('data-blob-idx'), 10)];
        if (p) downloadFile(p.bytes, 'extracted-' + p.sha256.slice(0, 10) + '.' + p.magic.ext.replace(/[^a-z0-9]/gi, '_') + '.bin.defanged', 'application/octet-stream');
      });
    });
    out.querySelectorAll('.dl-xor-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const p = res.smuggled[parseInt(btn.getAttribute('data-blob-idx'), 10)];
        const k = parseInt(btn.getAttribute('data-xor-key'), 10);
        if (p && k) {
          const decoded = C.xorBytes(p.bytes, [k]);
          downloadFile(decoded, 'xored-0x' + k.toString(16) + '-' + p.sha256.slice(0, 8) + '.bin.defanged', 'application/octet-stream');
        }
      });
    });
  }

  async function runDissection(text, filename) {
    const dz = document.getElementById('dropzone');
    if (dz) {
      dz.classList.remove('scanning');
      void dz.offsetWidth;
      dz.classList.add('scanning');
    }
    const metaEl = document.getElementById('file-meta');
    if (!text || !text.trim()) {
      toast('Paste or drop a .html, .svg, .hta, or script lure first');
      return;
    }
    currentFilename = filename || currentFilename || 'pasted-lure.txt';
    if (metaEl) metaEl.textContent = currentFilename + ' • ' + C.formatBytes(text.length);
    const res = await D.analyze(text, { filename: currentFilename });
    renderResults(res);
    // Focus specific tab if page asks for it
    const pref = document.getElementById('lure-workbench')?.getAttribute('data-default-tab');
    if (pref) {
      const btn = document.querySelector('.tab-btn[data-tab="' + pref + '"]');
      if (btn && res.findings.length >= 0) btn.click();
    }
    toast('Dissected statically in ' + res.meta.elapsedMs + ' ms (' + res.verdict + ')');
  }

  function initWorkbench() {
    const ta = document.getElementById('lure-input');
    const fileInput = document.getElementById('lure-file');
    const dz = document.getElementById('dropzone');
    const analyzeBtn = document.getElementById('analyze-btn');
    const clearBtn = document.getElementById('clear-btn');
    if (!ta || !analyzeBtn) return;

    analyzeBtn.addEventListener('click', () => runDissection(ta.value, currentFilename));
    if (clearBtn) clearBtn.addEventListener('click', () => {
      ta.value = '';
      currentFilename = 'pasted-lure.txt';
      const meta = document.getElementById('file-meta');
      if (meta) meta.textContent = 'Ready — paste or drop .html / .svg / .hta / .js / .eml';
      const rs = document.getElementById('results-shell');
      if (rs) rs.innerHTML = '<div class="results-empty">Paste any suspicious artifact or click a safe synthetic sample above to dissect it offline. Nothing is executed, rendered, or uploaded.</div>';
    });

    if (fileInput) {
      fileInput.addEventListener('change', async (e) => {
        const f = e.target.files && e.target.files[0];
        if (f) await handleFile(f);
      });
    }

    async function handleFile(f) {
      if (f.size > 15 * 1024 * 1024) {
        toast('File exceeds 15 MB client-side safety limit');
        return;
      }
      currentFilename = f.name;
      // Handle gzipped .svgz locally
      if (/\.svgz$/i.test(f.name) && typeof DecompressionStream !== 'undefined') {
        try {
          const ds = new DecompressionStream('gzip');
          const txt = await new Response(f.stream().pipeThrough(ds)).text();
          ta.value = txt;
          await runDissection(txt, f.name);
          return;
        } catch (_) { /* fall through to text */ }
      }
      const txt = await f.text();
      ta.value = txt;
      await runDissection(txt, f.name);
    }

    if (dz) {
      ['dragenter', 'dragover'].forEach(ev => dz.addEventListener(ev, (e) => {
        e.preventDefault();
        dz.classList.add('drag-over');
      }));
      ['dragleave', 'drop'].forEach(ev => dz.addEventListener(ev, (e) => {
        e.preventDefault();
        dz.classList.remove('drag-over');
      }));
      dz.addEventListener('drop', async (e) => {
        const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (f) await handleFile(f);
      });
    }

    // Sample buttons
    document.querySelectorAll('[data-sample]').forEach(btn => {
      btn.addEventListener('click', () => {
        const key = btn.getAttribute('data-sample');
        const sample = window.LureSamples && window.LureSamples[key];
        if (!sample) return;
        ta.value = sample.content;
        currentFilename = sample.filename;
        runDissection(sample.content, sample.filename);
      });
    });

    // Auto-load URL ?sample=<id>
    const params = new URLSearchParams(window.location.search);
    const sParam = params.get('sample');
    if (sParam && window.LureSamples && window.LureSamples[sParam]) {
      const sp = window.LureSamples[sParam];
      ta.value = sp.content;
      currentFilename = sp.filename;
      runDissection(sp.content, sp.filename);
    }

    // Ctrl+Enter shortcut
    ta.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        runDissection(ta.value, currentFilename);
      }
    });
  }

  // --- CyberChef-style Offline Quick Decoder Workbench ---
  function initQuickDecoder() {
    const inp = document.getElementById('dec-input');
    const out = document.getElementById('dec-output');
    const op = document.getElementById('dec-op');
    const keyInp = document.getElementById('dec-key');
    const runBtn = document.getElementById('dec-run');
    const copyBtn = document.getElementById('dec-copy');
    if (!inp || !out || !op || !runBtn) return;

    const run = async () => {
      const val = inp.value;
      const mode = op.value;
      const key = keyInp ? keyInp.value.trim() : '';
      let result = '';
      try {
        switch (mode) {
          case 'b64-utf8': result = new TextDecoder('utf-8', { fatal: false }).decode(C.base64ToBytes(val)); break;
          case 'b64-utf16': result = C.decodeUtf16le(C.base64ToBytes(val)); break;
          case 'b64-enc': result = C.bytesToBase64(new TextEncoder().encode(val)); break;
          case 'b32-dec': result = new TextDecoder('utf-8', { fatal: false }).decode(C.decodeBase32(val)); break;
          case 'hex-dec': result = new TextDecoder('utf-8', { fatal: false }).decode(C.hexToBytes(val)); break;
          case 'url-dec': result = decodeURIComponent(val); break;
          case 'html-ent': result = C.decodeHtmlEntities(val); break;
          case 'ps-clean': result = D.deobfuscateCommand(val).decoded; break;
          case 'reverse': result = val.split('').reverse().join(''); break;
          case 'defang': result = C.defang(val); break;
          case 'sha256': result = 'SHA-256: ' + await C.sha256Hex(val) + '\nSHA-1:   ' + C.sha1Sync(val) + '\nMD5:     ' + C.md5Sync(val); break;
          case 'xor-brute': {
            const bytes = /^[A-Za-z0-9+/=\s]{12,}$/.test(val.trim()) ? C.base64ToBytes(val) : C.hexToBytes(val);
            const hits = C.xorBruteForce(bytes);
            result = hits.length ? hits.map(h => h.keyHex + ' (score ' + h.score + ') → ' + h.magic.name + '\n  ' + h.preview).join('\n\n') : 'No high-confidence single-byte XOR key found.';
            break;
          }
          case 'xor-key': {
            const kHex = key.replace(/^0x/i, '');
            const kb = kHex && /^[0-9a-fA-F]+$/.test(kHex) ? C.hexToBytes(kHex) : new TextEncoder().encode(key || 'A');
            const srcBytes = C.hexToBytes(val).length >= 2 && /^[0-9a-fA-F\s]+$/.test(val.trim()) ? C.hexToBytes(val) : C.base64ToBytes(val);
            const x = C.xorBytes(srcBytes, kb);
            result = 'Magic: ' + C.detectMagic(x).name + '\n\n' + C.asciiSample(x, 1200) + '\n\n' + C.hexDump(x, 128);
            break;
          }
          case 'magic': {
            const bytes = /^[0-9a-fA-F\s]+$/.test(val.trim()) ? C.hexToBytes(val) : C.base64ToBytes(val);
            const m = C.detectMagic(bytes);
            result = 'Detected: ' + m.name + '\nExtension: ' + m.ext + '\nMIME: ' + m.mime + '\nEntropy: ' + C.shannonEntropy(bytes) + '\nSHA-256: ' + await C.sha256Hex(bytes) + '\n\n' + C.hexDump(bytes, 256);
            break;
          }
          default: result = val;
        }
      } catch (e) {
        result = 'Decode note: ' + e.message;
      }
      out.value = result;
    };
    runBtn.addEventListener('click', run);
    op.addEventListener('change', run);
    if (copyBtn) copyBtn.addEventListener('click', () => copyText(out.value, 'Decoded output'));
  }

  document.addEventListener('DOMContentLoaded', () => {
    initTheme();
    initMobileNav();
    initScrollTop();
    initStaticCopyButtons();
    initGuideSearch();
    initWorkbench();
    initQuickDecoder();
  });
})();
