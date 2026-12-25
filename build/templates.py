"""Reusable HTML, SVG, JSON-LD, Navbar, Footer & Hero templates for Lureflint."""
import html
import json

def make_logo_svg(prefix):
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="38" height="38" aria-hidden="true">
  <defs>
    <linearGradient id="{prefix}-bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0d172a"/><stop offset="100%" stop-color="#060a12"/>
    </linearGradient>
    <linearGradient id="{prefix}-fl" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#22d3ee"/><stop offset="100%" stop-color="#0ea5e9"/>
    </linearGradient>
    <linearGradient id="{prefix}-fr" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#6366f1"/><stop offset="100%" stop-color="#1e293b"/>
    </linearGradient>
  </defs>
  <rect x="2" y="2" width="60" height="60" rx="15" fill="url(#{prefix}-bg)" stroke="#22d3ee" stroke-opacity="0.65" stroke-width="2"/>
  <path d="M9 36 L27 32" stroke="#f43f5e" stroke-width="3.2" stroke-linecap="round"/>
  <circle cx="9.5" cy="36" r="2.2" fill="#f43f5e"/>
  <path d="M38 28 L54 20" stroke="#22d3ee" stroke-width="2.7" stroke-linecap="round"/>
  <path d="M39 32 L55 32" stroke="#10b981" stroke-width="2.7" stroke-linecap="round"/>
  <path d="M38 36 L54 44" stroke="#818cf8" stroke-width="2.7" stroke-linecap="round"/>
  <polygon points="32,11 45,32 32,53 19,32" fill="#0b1222" stroke="#22d3ee" stroke-width="1.6" stroke-linejoin="round"/>
  <polygon points="32,11 32,32 19,32" fill="url(#{prefix}-fl)" opacity="0.95"/>
  <polygon points="32,11 45,32 32,32" fill="url(#{prefix}-fr)" opacity="0.9"/>
  <polygon points="19,32 32,32 32,53" fill="#0891b2" opacity="0.68"/>
  <polygon points="32,32 45,32 32,53" fill="#1e3a5f" opacity="0.9"/>
  <polygon points="32,26 36.5,32 32,38 27.5,32" fill="#f8fafc"/>
</svg>'''


LOGO_SVG_HEADER = make_logo_svg("lfh")
LOGO_SVG_FOOTER = make_logo_svg("lff")

HERO_SVG = '''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 560 410" role="img" aria-label="Animated static lure dissection chamber showing HTML, SVG, ClickFix and QR inputs refracting into decoded IOCs">
  <defs>
    <linearGradient id="h-panel" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0f1d36"/><stop offset="100%" stop-color="#070e1c"/>
    </linearGradient>
    <linearGradient id="h-beam" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#f43f5e" stop-opacity="0.9"/>
      <stop offset="100%" stop-color="#f59e0b" stop-opacity="0.9"/>
    </linearGradient>
    <linearGradient id="h-scan" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#22d3ee" stop-opacity="0"/>
      <stop offset="50%" stop-color="#22d3ee" stop-opacity="0.9"/>
      <stop offset="100%" stop-color="#10b981" stop-opacity="0"/>
    </linearGradient>
    <linearGradient id="h-p1" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#22d3ee"/><stop offset="100%" stop-color="#0284c7"/>
    </linearGradient>
    <linearGradient id="h-p2" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#818cf8"/><stop offset="100%" stop-color="#312e81"/>
    </linearGradient>
    <pattern id="h-grid" width="28" height="28" patternUnits="userSpaceOnUse">
      <path d="M28 0H0V28" fill="none" stroke="#1e2d4a" stroke-width="0.8" opacity="0.55"/>
    </pattern>
  </defs>
  <rect x="0" y="0" width="560" height="410" rx="16" fill="url(#h-panel)"/>
  <rect x="0" y="0" width="560" height="410" rx="16" fill="url(#h-grid)"/>
  <!-- Status header inside chamber -->
  <rect x="18" y="16" width="524" height="34" rx="8" fill="#070e1c" stroke="#1e2d4a"/>
  <circle cx="34" cy="33" r="4.5" fill="#f43f5e"/>
  <circle cx="50" cy="33" r="4.5" fill="#f59e0b"/>
  <circle cx="66" cy="33" r="4.5" fill="#10b981"/>
  <text x="86" y="37" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="11">INERT_DISSECTOR // NO_EXEC • NO_IFRAME • NO_UPLOAD</text>
  <rect x="444" y="23" width="84" height="20" rx="10" fill="rgba(16,185,129,0.16)" stroke="#10b981" stroke-opacity="0.5"/>
  <text x="486" y="36.5" text-anchor="middle" fill="#34d399" font-family="ui-monospace, Consolas, monospace" font-size="9.5" font-weight="700">100% LOCAL</text>
  <!-- Left input lure cards -->
  <g class="float-node">
    <rect x="22" y="84" width="142" height="58" rx="10" fill="#141328" stroke="#f43f5e" stroke-opacity="0.7"/>
    <text x="34" y="106" fill="#fda4af" font-family="ui-monospace, Consolas, monospace" font-size="10.5" font-weight="700">clickfix.html</text>
    <text x="34" y="122" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="9">clipboard.writeText</text>
    <text x="34" y="134" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="8.5">PS -enc UTF16LE</text>
  </g>
  <g class="float-node-2">
    <rect x="22" y="172" width="142" height="58" rx="10" fill="#0d1d34" stroke="#f59e0b" stroke-opacity="0.7"/>
    <text x="34" y="194" fill="#fcd34d" font-family="ui-monospace, Consolas, monospace" font-size="10.5" font-weight="700">invoice.svg</text>
    <text x="34" y="210" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="9">&lt;foreignObject&gt; + QR</text>
    <text x="34" y="222" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="8.5">data:text/html;b64</text>
  </g>
  <g class="float-node-3">
    <rect x="22" y="260" width="142" height="58" rx="10" fill="#0e1a30" stroke="#818cf8" stroke-opacity="0.7"/>
    <text x="34" y="282" fill="#a5b4fc" font-family="ui-monospace, Consolas, monospace" font-size="10.5" font-weight="700">smuggle.hta</text>
    <text x="34" y="298" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="9">Blob + Uint8Array</text>
    <text x="34" y="310" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="8.5">XOR 0x42 • ZIP/ISO</text>
  </g>
  <!-- Animated incoming rays -->
  <path class="dash-flow" d="M164 113 C200 113, 210 185, 240 198" fill="none" stroke="url(#h-beam)" stroke-width="2.4"/>
  <path class="dash-flow" d="M164 201 L236 201" fill="none" stroke="#f59e0b" stroke-width="2.4"/>
  <path class="dash-flow" d="M164 289 C200 289, 210 215, 240 205" fill="none" stroke="#818cf8" stroke-width="2.4"/>
  <!-- Animated laser scan beam -->
  <g class="scan-beam">
    <rect x="218" y="198" width="124" height="4" rx="2" fill="url(#h-scan)"/>
  </g>
  <!-- Center faceted Lureflint Prism -->
  <g class="prism-spin" transform="translate(280,201)">
    <circle r="76" fill="none" stroke="#22d3ee" stroke-opacity="0.22" stroke-width="1.2" stroke-dasharray="5 6"/>
    <circle r="57" fill="none" stroke="#6366f1" stroke-opacity="0.32" stroke-width="1.2"/>
    <polygon points="0,-54 40,0 0,54 -40,0" fill="#091326" stroke="#22d3ee" stroke-width="2" stroke-linejoin="round"/>
    <polygon points="0,-54 0,0 -40,0" fill="url(#h-p1)" opacity="0.92"/>
    <polygon points="0,-54 40,0 0,0" fill="url(#h-p2)" opacity="0.88"/>
    <polygon points="-40,0 0,0 0,54" fill="#0891b2" opacity="0.65"/>
    <polygon points="0,0 40,0 0,54" fill="#1e3a5f" opacity="0.92"/>
    <polygon points="0,-16 12,0 0,16 -12,0" fill="#f8fafc"/>
  </g>
  <!-- Animated outgoing decoded IOC rays -->
  <path class="dash-flow" d="M322 194 C356 176, 368 106, 396 106" fill="none" stroke="#22d3ee" stroke-width="2.3"/>
  <path class="dash-flow" d="M324 201 L396 184" fill="none" stroke="#10b981" stroke-width="2.3"/>
  <path class="dash-flow" d="M324 205 L396 254" fill="none" stroke="#f59e0b" stroke-width="2.3"/>
  <path class="dash-flow" d="M322 210 C356 238, 368 318, 396 318" fill="none" stroke="#818cf8" stroke-width="2.3"/>
  <!-- Right extracted IOC output pills -->
  <g transform="translate(396,82)">
    <rect width="144" height="46" rx="9" fill="#0a1c2e" stroke="#22d3ee" stroke-opacity="0.7"/>
    <text x="12" y="20" fill="#67e8f9" font-family="ui-monospace, Consolas, monospace" font-size="9.5" font-weight="700">DECODED PS/MSHTA</text>
    <text x="12" y="35" fill="#cbd5e1" font-family="ui-monospace, Consolas, monospace" font-size="8.5">hxxps://ioc[.]invalid</text>
  </g>
  <g transform="translate(396,158)">
    <rect width="144" height="46" rx="9" fill="#0a201d" stroke="#10b981" stroke-opacity="0.7"/>
    <text x="12" y="20" fill="#6ee7b7" font-family="ui-monospace, Consolas, monospace" font-size="9.5" font-weight="700">LOCAL QR DECODE</text>
    <text x="12" y="35" fill="#cbd5e1" font-family="ui-monospace, Consolas, monospace" font-size="8.5">Reed-Solomon v1–v10</text>
  </g>
  <g transform="translate(396,230)">
    <rect width="144" height="46" rx="9" fill="#1f180b" stroke="#f59e0b" stroke-opacity="0.7"/>
    <text x="12" y="20" fill="#fcd34d" font-family="ui-monospace, Consolas, monospace" font-size="9.5" font-weight="700">MAGIC + XOR KEY</text>
    <text x="12" y="35" fill="#cbd5e1" font-family="ui-monospace, Consolas, monospace" font-size="8.5">MZ • PK • CD001 • LNK</text>
  </g>
  <g transform="translate(396,296)">
    <rect width="144" height="46" rx="9" fill="#13162f" stroke="#818cf8" stroke-opacity="0.7"/>
    <text x="12" y="20" fill="#c7d2fe" font-family="ui-monospace, Consolas, monospace" font-size="9.5" font-weight="700">SHA-256 &amp; YARA</text>
    <text x="12" y="35" fill="#cbd5e1" font-family="ui-monospace, Consolas, monospace" font-size="8.5">Export JSON/CSV/MD</text>
  </g>
  <!-- Bottom telemetry bar -->
  <rect x="22" y="358" width="516" height="34" rx="8" fill="#070e1c" stroke="#1e2d4a"/>
  <text x="36" y="379" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="10">SHA-256: <tspan fill="#22d3ee">7b38bbda…924aaa</tspan>  •  ENTROPY: <tspan fill="#f59e0b">6.84</tspan>  •  PARSE: <tspan fill="#10b981">2.4 ms</tspan></text>
</svg>'''


def esc(s):
    return html.escape(str(s if s is not None else ""), quote=True)


def jsonld_script(graph_items):
    payload = {"@context": "https://schema.org", "@graph": graph_items}
    data = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    return f'<script type="application/ld+json">{data}</script>'


def render_ad_slot(cfg, slot_key):
    pub = cfg.get("adsensePublisherId", "").strip()
    slot = cfg.get("adsenseSlots", {}).get(slot_key, "").strip()
    if cfg.get("adsenseEnabled") and pub and slot:
        return (
            f'<div class="ad-slot-reserve ads-active" aria-label="Advertisement">'
            f'<ins class="adsbygoogle" style="display:block;width:100%" '
            f'data-ad-client="{esc(pub)}" data-ad-slot="{esc(slot)}" '
            f'data-ad-format="auto" data-full-width-responsive="true"></ins>'
            f'<script>(adsbygoogle = window.adsbygoogle || []).push({{}});</script></div>'
        )
    return ""


def render_page(cfg, *, rel, canonical_path, title, description, body_html,
                og_type="website", jsonld=None, include_tool_js=False,
                active_nav="", robots="index, follow, max-image-preview:large, max-snippet:-1",
                extra_head="", date_published=None, date_modified=None):
    domain = cfg["domain"].rstrip("/")
    canonical_url = domain + canonical_path
    og_image = domain + "/assets/images/og-image.png"
    brand = cfg["brandName"]
    adsense_script = ""
    if cfg.get("adsenseEnabled") and cfg.get("adsensePublisherId"):
        pub = esc(cfg["adsensePublisherId"])
        adsense_script = (
            f'<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client={pub}" '
            f'crossorigin="anonymous"></script>'
        )

    article_meta = ""
    if og_type == "article" and date_published:
        article_meta += f'<meta property="article:published_time" content="{esc(date_published)}">'
        if date_modified:
            article_meta += f'<meta property="article:modified_time" content="{esc(date_modified)}">'

    tool_scripts = ""
    if include_tool_js:
        tool_scripts = (
            f'<script src="{rel}assets/js/crypto-utils.js" defer></script>\n'
            f'  <script src="{rel}assets/js/qr-decoder.js" defer></script>\n'
            f'  <script src="{rel}assets/js/dissector.js" defer></script>\n'
            f'  <script src="{rel}assets/js/samples.js" defer></script>\n'
        )

    nav_items = [
        ("home", "Dissector", f"{rel}index.html"),
        ("tools", "Tools", f"{rel}tools/index.html"),
        ("guides", "520+ Guides", f"{rel}guides/index.html"),
        ("samples", "Samples", f"{rel}samples/index.html"),
        ("about", "About", f"{rel}about/index.html"),
        ("contact", "Contact", f"{rel}contact/index.html"),
    ]
    nav_links_html = "".join(
        f'<li><a href="{href}"{" class=\"active\"" if key == active_nav else ""}>{label}</a></li>'
        for key, label, href in nav_items
    )
    mobile_links_html = "".join(
        f'<a href="{href}">{label}</a>' for _, label, href in nav_items
    )
    donate_url = cfg.get("donateUrl", "").strip()
    dev_name = cfg.get("developerName", "").strip()
    dev_url = cfg.get("developerUrl", "").strip()
    heart_svg = (
        '<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">'
        '<path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09'
        'C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z"/></svg>'
    )
    header_donate_html = (
        f'<a class="btn btn-donate btn-sm header-donate" href="{esc(donate_url)}" target="_blank" rel="noopener noreferrer" aria-label="Donate via PayPal">'
        f'{heart_svg}<span>Donate</span></a>'
        if donate_url else ""
    )
    mobile_donate_html = (
        f'<a class="mobile-donate" href="{esc(donate_url)}" target="_blank" rel="noopener noreferrer">'
        f'{heart_svg}<span>Support &amp; Donate (PayPal)</span></a>'
        if donate_url else ""
    )
    footer_donate_html = (
        f'<div class="footer-support">'
        f'<a class="btn btn-donate btn-sm" href="{esc(donate_url)}" target="_blank" rel="noopener noreferrer" aria-label="Donate via PayPal">'
        f'{heart_svg}<span>Donate via PayPal</span></a>'
        f'</div>'
        if donate_url else ""
    )
    dev_credit_html = (
        f' &middot; Developed by <a class="dev-credit" href="{esc(dev_url)}" target="_blank" rel="noopener noreferrer">{esc(dev_name)}</a>'
        if (dev_name and dev_url) else ""
    )

    ld_block = jsonld_script(jsonld) if jsonld else ""

    return f'''<!doctype html>
<html lang="{esc(cfg['language'])}" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="{esc(cfg['themeColor'])}">
  <meta http-equiv="X-Content-Type-Options" content="nosniff">
  <meta name="referrer" content="strict-origin-when-cross-origin">
  <title>{esc(title)}</title>
  <meta name="description" content="{esc(description)}">
  <meta name="robots" content="{esc(robots)}">
  <link rel="canonical" href="{esc(canonical_url)}">
  <link rel="alternate" type="application/rss+xml" title="{esc(brand)} Threat Guides" href="{esc(domain)}/feed.xml">
  <link rel="manifest" href="{rel}site.webmanifest">
  <link rel="icon" href="{rel}favicon.svg" type="image/svg+xml">
  <link rel="icon" href="{rel}favicon.ico" sizes="any">
  <link rel="icon" type="image/png" sizes="32x32" href="{rel}assets/icons/favicon-32x32.png">
  <link rel="icon" type="image/png" sizes="16x16" href="{rel}assets/icons/favicon-16x16.png">
  <link rel="apple-touch-icon" sizes="180x180" href="{rel}assets/icons/apple-touch-icon.png">
  <meta property="og:site_name" content="{esc(brand)}">
  <meta property="og:type" content="{esc(og_type)}">
  <meta property="og:locale" content="{esc(cfg['locale'])}">
  <meta property="og:title" content="{esc(title)}">
  <meta property="og:description" content="{esc(description)}">
  <meta property="og:url" content="{esc(canonical_url)}">
  <meta property="og:image" content="{esc(og_image)}">
  <meta property="og:image:type" content="image/png">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta property="og:image:alt" content="Lureflint — Static HTML Smuggling, Phishing SVG &amp; ClickFix Lure Dissector">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="{esc(title)}">
  <meta name="twitter:description" content="{esc(description)}">
  <meta name="twitter:image" content="{esc(og_image)}">
  <meta name="twitter:image:alt" content="Lureflint — Static HTML Smuggling, Phishing SVG &amp; ClickFix Lure Dissector">
  {article_meta}
  <link rel="stylesheet" href="{rel}assets/css/styles.css">
  {ld_block}
  {adsense_script}
  {extra_head}
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to main content</a>
  <header class="site-header" role="banner">
    <div class="container nav-inner">
      <a class="brand" href="{rel}index.html" aria-label="{esc(brand)} Home">
        {LOGO_SVG_HEADER}
        <span>Lure<span class="brand-accent">flint</span></span>
        <span class="brand-tag">Offline</span>
      </a>
      <nav aria-label="Primary Navigation">
        <ul class="nav-links">{nav_links_html}</ul>
      </nav>
      <div class="nav-actions">
        {header_donate_html}
        <button type="button" class="icon-btn" id="theme-toggle" aria-label="Switch theme"></button>
        <a class="btn btn-primary btn-sm nav-cta-desktop" href="{rel}index.html#lure-workbench">Open Dissector</a>
        <button type="button" class="icon-btn menu-toggle" id="menu-toggle" aria-label="Toggle menu" aria-expanded="false" aria-controls="mobile-nav">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
        </button>
      </div>
    </div>
  </header>
  <nav id="mobile-nav" class="mobile-nav" aria-label="Mobile Navigation">
    {mobile_links_html}
    {mobile_donate_html}
  </nav>

  <main id="main-content" role="main">
    {body_html}
  </main>

  <footer class="site-footer" role="contentinfo">
    <div class="container">
      <div class="footer-grid">
        <div class="footer-col">
          <a class="brand" href="{rel}index.html" style="margin-bottom:12px">
            {LOGO_SVG_FOOTER}
            <span>Lure<span class="brand-accent">flint</span></span>
          </a>
          <p style="color:var(--text-secondary);font-size:0.9rem;max-width:340px;margin:0 0 14px">
            Free, 100% client-side static lure dissector for SOC analysts. Inspect HTML smuggling, weaponized <code>.svg</code> attachments, ClickFix fake-CAPTCHA payloads, and <code>.hta</code> files with zero execution and zero upload telemetry.
          </p>
          <span class="pill pill-safe">Zero-Upload • Inert AST • Offline QR</span>
          {footer_donate_html}
        </div>
        <div class="footer-col">
          <h4>Core Tools</h4>
          <ul>
            <li><a href="{rel}tools/clickfix-decoder/index.html">ClickFix Payload Decoder</a></li>
            <li><a href="{rel}tools/svg-phishing-analyzer/index.html">SVG Phishing Analyzer</a></li>
            <li><a href="{rel}tools/html-smuggling-extractor/index.html">HTML Smuggling Extractor</a></li>
            <li><a href="{rel}tools/qr-code-decoder/index.html">Offline Phishing QR Decoder</a></li>
            <li><a href="{rel}tools/hta-deobfuscator/index.html">HTA Static Deobfuscator</a></li>
            <li><a href="{rel}tools/xor-brute-forcer/index.html">XOR Magic-Byte Brute Forcer</a></li>
          </ul>
        </div>
        <div class="footer-col">
          <h4>Knowledge Base</h4>
          <ul>
            <li><a href="{rel}guides/index.html">All 520+ Security Guides</a></li>
            <li><a href="{rel}categories/clickfix-lures/index.html">ClickFix Lure Families</a></li>
            <li><a href="{rel}categories/svg-phishing/index.html">SVG &amp; Quishing Vectors</a></li>
            <li><a href="{rel}categories/html-smuggling/index.html">HTML Smuggling Primitives</a></li>
            <li><a href="{rel}categories/detection-rules/index.html">YARA, Sigma &amp; KQL Rules</a></li>
            <li><a href="{rel}samples/index.html">Safe Test Fixtures</a></li>
          </ul>
        </div>
        <div class="footer-col">
          <h4>Trust &amp; Governance</h4>
          <ul>
            <li><a href="{rel}about/index.html">About Lureflint</a></li>
            <li><a href="{rel}methodology/index.html">Static Parsing Methodology</a></li>
            <li><a href="{rel}editorial-policy/index.html">Editorial Policy</a></li>
            <li><a href="{rel}privacy-policy/index.html">Privacy Policy</a></li>
            <li><a href="{rel}terms/index.html">Terms of Service</a></li>
            <li><a href="{rel}cookie-policy/index.html">Cookie &amp; Ad Policy</a></li>
            <li><a href="{rel}disclaimer/index.html">Defensive Use Disclaimer</a></li>
            <li><a href="{rel}security/index.html">Security Policy</a></li>
            <li><a href="{rel}contact/index.html">Contact</a></li>
            <li><a href="{rel}sitemap/index.html">HTML Sitemap</a></li>
          </ul>
        </div>
      </div>
      <div class="footer-bottom">
        <span>&copy; 2026 {esc(cfg['organizationName'])}. Built strictly for authorized defensive analysis and education.{dev_credit_html}</span>
        <span><a href="{rel}faq/index.html">FAQ</a> &middot; <a href="{rel}changelog/index.html">Changelog</a> &middot; <a href="{rel}feed.xml">RSS Feed</a> &middot; <a href="{rel}llms.txt">llms.txt</a></span>
      </div>
    </div>
  </footer>

  <!-- Circular Percentage / Progress Go-To-Top Button -->
  <button type="button" id="scroll-top-btn" class="scroll-top-btn" aria-label="Back to top (0% scrolled)" title="Back to top">
    <svg class="progress-ring" viewBox="0 0 58 58" aria-hidden="true">
      <defs>
        <linearGradient id="lf-scroll-grad" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#22d3ee"/>
          <stop offset="50%" stop-color="#818cf8"/>
          <stop offset="100%" stop-color="#10b981"/>
        </linearGradient>
      </defs>
      <circle class="ring-track" cx="29" cy="29" r="25"/>
      <circle class="ring-fill" cx="29" cy="29" r="25"/>
    </svg>
    <span class="scroll-top-inner">
      <svg class="arrow" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <polyline points="18 15 12 9 6 15"/>
      </svg>
      <span class="scroll-pct">0%</span>
    </span>
  </button>

  {tool_scripts}<script src="{rel}assets/js/app.js" defer></script>
</body>
</html>
'''
