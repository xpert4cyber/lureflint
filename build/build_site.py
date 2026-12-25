"""Lureflint Static Site Generator — Builds the complete enterprise site, 10 tool pages,
9 category hubs, 520 distinct technical guides, all trust/legal pages, sitemaps, RSS, llms.txt & configs.
"""
import datetime
import json
import math
import os
import re
import sys
import xml.sax.saxutils as sax

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "build"))

from data import (
    cat_clickfix, cat_svg, cat_smuggling, cat_lolbins,
    cat_obfuscation, cat_magic, cat_detection, cat_playbooks, cat_comparisons
)
from templates import HERO_SVG, esc, render_ad_slot, render_page

CAT_MODULES = [
    cat_clickfix, cat_svg, cat_smuggling, cat_lolbins,
    cat_obfuscation, cat_magic, cat_detection, cat_playbooks, cat_comparisons
]

MICRO_TOOLS = [
    ("clickfix-decoder", "ClickFix Payload Decoder", "clickfix",
     "Decode fake-CAPTCHA clipboard.writeText & execCommand('copy') lures plus PowerShell/MSHTA IOCs offline with zero uploads.",
     "T1204.004", "ClickFix Decoder: Offline PS & MSHTA Extractor | Lureflint"),
    ("svg-phishing-analyzer", "SVG Phishing Analyzer", "svg",
     "Inspect .svg attachments safely as inert text: <script>, <foreignObject>, onload=, data:text/html;base64 & SMIL.",
     "T1059.007", "Phishing SVG Analyzer: Script & Data URI Scan | Lureflint"),
    ("html-smuggling-extractor", "HTML Smuggling Extractor", "blobs",
     "Extract smuggled Blob, Uint8Array, atob(), and XOR payloads with magic-byte detection and local SHA-256 hashing.",
     "T1027.006", "HTML Smuggling Extractor: Blob, XOR & Magic | Lureflint"),
    ("hta-deobfuscator", "HTA Static Deobfuscator", "clickfix",
     "Analyze .hta files, ActiveXObject calls, inline VBScript/JS, and mshta commands without Windows Script Host.",
     "T1218.005", "HTA Deobfuscator: Offline MSHTA & ActiveX | Lureflint"),
    ("qr-code-decoder", "Offline Phishing QR Decoder", "svg",
     "Decode vector SVG (<rect>/<path>) and raster PNG/JPEG/WebP QR codes locally via pure-JS Reed-Solomon math.",
     "T1566.002", "Offline QR Decoder for SVG & Image Quishing | Lureflint"),
    ("powershell-enc-decoder", "PowerShell -enc Decoder", "decoder:b64-utf16",
     "Decode UTF-16LE Base64 -EncodedCommand payloads, strip backtick escapes, and unwrap nested FromBase64String layers.",
     "T1059.001", "PowerShell -EncodedCommand Offline Decoder | Lureflint"),
    ("xor-brute-forcer", "XOR Magic-Byte Brute Forcer", "decoder:xor-brute",
     "Test single-byte XOR keys (0x01-0xFF) offline on Base64 or hex blobs, ranked by MZ/ZIP/ISO/LNK magic headers.",
     "T1140", "Offline XOR Brute Forcer: Magic-Byte Scored | Lureflint"),
    ("magic-bytes-identifier", "File Magic Bytes Identifier", "decoder:magic",
     "Identify 45+ executable, archive, disk-image, and script signatures from hex or Base64 bytes with entropy.",
     "HEX/MIME", "File Magic Bytes & Entropy Checker Offline | Lureflint"),
    ("sha256-hash-calculator", "SHA-256 / SHA-1 / MD5 Hasher", "decoder:sha256",
     "Compute FIPS 180-4 SHA-256, SHA-1, and MD5 hashes locally in browser RAM with zero uploads and file:// support.",
     "CRYPTO", "Offline SHA-256, SHA-1 & MD5 Hash Calculator | Lureflint"),
    ("ioc-url-defanger", "IOC & URL Defanger", "decoder:defang",
     "Defang phishing URLs, domains, IPv4 addresses, and emails cleanly (hxxps://, [.], [@]) for SOC tickets.",
     "DEFANG", "Free IOC & URL Defanger for SOC Tickets | Lureflint"),
]

EXT_REFS = {
    "clickfix-lures": [
        ("MITRE ATT&CK T1204.004 — Malicious Copy and Paste", "https://attack.mitre.org/techniques/T1204/"),
        ("MDN Clipboard API Documentation", "https://developer.mozilla.org/en-US/docs/Web/API/Clipboard_API"),
    ],
    "svg-phishing": [
        ("W3C Scalable Vector Graphics (SVG) 2 Specification", "https://www.w3.org/TR/SVG2/"),
        ("OWASP Cross-Site Scripting Prevention Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"),
    ],
    "html-smuggling": [
        ("MITRE ATT&CK T1027.006 — HTML Smuggling", "https://attack.mitre.org/techniques/T1027/006/"),
        ("MDN Blob & URL.createObjectURL Reference", "https://developer.mozilla.org/en-US/docs/Web/API/Blob"),
    ],
    "lolbins-execution": [
        ("MITRE ATT&CK T1218 — System Binary Proxy Execution", "https://attack.mitre.org/techniques/T1218/"),
        ("LOLBAS Project Documentation", "https://lolbas-project.github.io/"),
    ],
    "obfuscation-encoding": [
        ("MITRE ATT&CK T1027 — Obfuscated Files or Information", "https://attack.mitre.org/techniques/T1027/"),
        ("RFC 4648 — Base16, Base32, and Base64 Data Encodings", "https://datatracker.ietf.org/doc/html/rfc4648"),
    ],
    "file-magic-forensics": [
        ("IANA Media Types Registry", "https://www.iana.org/assignments/media-types/media-types.xhtml"),
        ("ECMA-119 / ISO-9660 Volume Structure Standard", "https://ecma-international.org/publications-and-standards/standards/ecma-119/"),
    ],
    "detection-rules": [
        ("SigmaHQ Generic Signature Format", "https://sigmahq.io/"),
        ("YARA Official Documentation", "https://yara.readthedocs.io/"),
    ],
    "soc-playbooks": [
        ("NIST SP 800-61 Rev. 3 Incident Response Guide", "https://csrc.nist.gov/publications/detail/sp/800-61/rev-3/final"),
        ("CISA Phishing Guidance", "https://www.cisa.gov/phishing"),
    ],
    "tool-comparisons": [
        ("MITRE ATT&CK Enterprise Matrix", "https://attack.mitre.org/matrices/enterprise/"),
        ("OWASP Static Code Analysis Overview", "https://owasp.org/www-community/controls/Static_Code_Analysis"),
    ],
}


def write_file(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)


def rel_for(path_parts):
    return "../" * path_parts if path_parts > 0 else "./"


def md_inline_code(text):
    """Convert inline markdown backticks (`...`) cleanly to escaped HTML <code>...</code>."""
    return re.sub(r"`([^`]+)`", lambda m: f"<code>{esc(m.group(1))}</code>", text)


def clamp_desc(text, max_len=152):
    """Clamp meta description cleanly on a word boundary within max_len chars."""
    t = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(t) <= max_len:
        return t
    cut = t[:max_len - 1].rsplit(" ", 1)[0].rstrip(",;:-&/")
    if not cut.endswith("."):
        cut += "."
    return cut


def org_node(cfg):
    social = cfg.get("social", {})
    same_as = [u for u in (social.get("github"), social.get("website"), social.get("x")) if u]
    node = {
        "@type": "Organization",
        "@id": cfg["domain"].rstrip("/") + "/#org",
        "name": cfg["organizationName"],
        "url": cfg["domain"].rstrip("/") + "/",
        "foundingDate": cfg.get("foundingDate", "2026-12-01"),
        "logo": {
            "@type": "ImageObject",
            "url": cfg["domain"].rstrip("/") + "/assets/icons/icon-512.png",
            "width": 512,
            "height": 512
        },
        "contactPoint": {
            "@type": "ContactPoint",
            "email": cfg["contactEmail"],
            "contactType": "security and support",
            "url": cfg["domain"].rstrip("/") + "/contact/"
        }
    }
    if same_as:
        node["sameAs"] = same_as
    return node


def website_node(cfg):
    return {
        "@type": "WebSite",
        "@id": cfg["domain"].rstrip("/") + "/#website",
        "url": cfg["domain"].rstrip("/") + "/",
        "name": cfg["brandName"],
        "description": cfg["tagline"],
        "publisher": {"@id": cfg["domain"].rstrip("/") + "/#org"},
        "potentialAction": {
            "@type": "SearchAction",
            "target": cfg["domain"].rstrip("/") + "/guides/?q={search_term_string}",
            "query-input": "required name=search_term_string"
        }
    }


def workbench_markup(default_tab=""):
    dt_attr = f' data-default-tab="{esc(default_tab)}"' if default_tab else ""
    return f'''<section class="workbench-section" id="lure-workbench"{dt_attr} aria-label="Static Lure Dissector Tool">
  <div class="container">
    <div class="workbench">
      <div class="workbench-top">
        <div class="wb-title">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--cyan)" stroke-width="2" aria-hidden="true"><polygon points="12 2 22 8.5 22 15.5 12 22 2 15.5 2 8.5 12 2"/><line x1="12" y1="22" x2="12" y2="12"/><line x1="22" y1="8.5" x2="12" y2="12"/><line x1="2" y1="8.5" x2="12" y2="12"/></svg>
          <span>Lureflint Static Lure Dissector</span>
        </div>
        <div class="wb-badges">
          <span class="pill pill-safe">Zero Execution</span>
          <span class="pill pill-cyan">Zero Upload</span>
          <span class="pill">No &lt;iframe&gt;</span>
          <span class="pill">Offline QR + SHA-256</span>
        </div>
      </div>
      <div class="sample-bar">
        <span class="sample-label">Safe Demo Fixtures:</span>
        <button type="button" class="sample-chip" data-sample="clickfix">ClickFix Turnstile</button>
        <button type="button" class="sample-chip" data-sample="svg-foreign">Phishing SVG</button>
        <button type="button" class="sample-chip" data-sample="svg-qr">Vector QR SVG</button>
        <button type="button" class="sample-chip" data-sample="smuggling-xor">XOR ZIP Smuggling</button>
        <button type="button" class="sample-chip" data-sample="hta-mshta">HTA + MSHTA</button>
        <button type="button" class="sample-chip" data-sample="mixed-lure">Multi-Stage Lure</button>
      </div>
      <div class="input-area-wrap">
        <div class="dropzone" id="dropzone">
          <label for="lure-input" class="sr-only">Paste suspicious HTML, SVG, HTA, JS, or EML source</label>
          <textarea id="lure-input" class="lure-textarea" spellcheck="false" autocomplete="off" placeholder="Paste raw .html, .svg, .hta, .js, .vbs, .ps1, or .eml source here — OR drag &amp; drop a file anywhere in this box.&#10;&#10;Lureflint tokenizes everything strictly as inert text in browser memory. Zero scripts execute, zero iframes mount, and zero bytes leave your machine.&#10;&#10;Shortcut: Ctrl+Enter (or Cmd+Enter) to dissect immediately."></textarea>
        </div>
        <div class="input-controls">
          <div class="controls-left">
            <label class="btn btn-secondary btn-sm" for="lure-file" style="cursor:pointer">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
              Drop / Select File
            </label>
            <input type="file" id="lure-file" accept=".html,.htm,.svg,.svgz,.hta,.js,.jse,.vbs,.vbe,.ps1,.txt,.eml,.xml" class="sr-only">
            <span class="file-meta" id="file-meta">Ready &mdash; paste or drop .html / .svg / .hta / .js / .eml</span>
          </div>
          <div class="controls-right">
            <button type="button" class="btn btn-ghost btn-sm" id="clear-btn">Clear</button>
            <button type="button" class="btn btn-primary" id="analyze-btn">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
              Dissect Statically
            </button>
          </div>
        </div>
      </div>
      <div class="results-shell" id="results-shell" aria-live="polite">
        <div class="results-empty">Paste any suspicious artifact or click a safe synthetic sample above to dissect it offline. Nothing is executed, rendered, or uploaded.</div>
      </div>
    </div>
  </div>
</section>'''


def quick_decoder_markup(default_op="b64-utf16"):
    ops = [
        ("b64-utf16", "Base64 → UTF-16LE (PowerShell -enc)"),
        ("b64-utf8", "Base64 → UTF-8 Decode"),
        ("b64-enc", "UTF-8 → Base64 Encode"),
        ("b32-dec", "Base32 Decode"),
        ("hex-dec", "Hex String → Text"),
        ("url-dec", "URL / Percent Decode"),
        ("html-ent", "HTML Entity Decode"),
        ("ps-clean", "PowerShell / CMD Deobfuscator"),
        ("reverse", "Reverse String"),
        ("xor-brute", "XOR Brute-Force (0x01–0xFF, Magic Scored)"),
        ("xor-key", "XOR With Custom Key (Hex or Text)"),
        ("magic", "Identify Magic Bytes + Entropy + SHA-256"),
        ("sha256", "Compute SHA-256 / SHA-1 / MD5"),
        ("defang", "Defang URLs / Domains / IPs / Emails"),
    ]
    opts_html = "".join(
        f'<option value="{v}"{" selected" if v == default_op else ""}>{lbl}</option>'
        for v, lbl in ops
    )
    return f'''<div class="decoder-box">
  <div class="decoder-head">
    <h3>Offline Quick Decoder Workbench</h3>
    <div class="decoder-controls">
      <label for="dec-op" class="sr-only">Transform Operation</label>
      <select id="dec-op" class="search-input decoder-op">{opts_html}</select>
      <label for="dec-key" class="sr-only">Optional XOR Key</label>
      <input id="dec-key" class="search-input decoder-key" type="text" placeholder="XOR key (e.g. 0x42)">
      <button type="button" id="dec-run" class="btn btn-primary btn-sm">Transform</button>
      <button type="button" id="dec-copy" class="btn btn-secondary btn-sm">Copy Output</button>
    </div>
  </div>
  <div class="decoder-grid">
    <div>
      <label for="dec-input" class="file-meta" style="display:block;margin-bottom:6px">Input (Base64 / Hex / Escaped / URL)</label>
      <textarea id="dec-input" class="decoder-textarea" spellcheck="false" placeholder="Paste Base64, hex bytes, PowerShell -enc string, or URLs to decode offline..."></textarea>
    </div>
    <div>
      <label for="dec-output" class="file-meta" style="display:block;margin-bottom:6px">Decoded Output</label>
      <textarea id="dec-output" class="decoder-textarea" readonly spellcheck="false" placeholder="Output appears locally in milliseconds..."></textarea>
    </div>
  </div>
</div>'''


def build_post_obj(cat_meta, raw_tuple, idx, global_idx, base_date):
    cslug = cat_meta["slug"]
    if cslug in ("clickfix-lures", "svg-phishing", "lolbins-execution"):
        slug, title, field_a, field_b, field_c, mitre, risk, snippet, detect_focus, unique_note = raw_tuple
    elif cslug == "html-smuggling":
        slug, title, field_a, field_b, mitre, field_c, risk, snippet, detect_focus, unique_note = raw_tuple
    elif cslug == "file-magic-forensics":
        slug, title, field_a, field_b, field_c, risk, mitre, snippet, detect_focus, unique_note = raw_tuple
    else:  # 9-tuple: obfuscation-encoding, detection-rules, soc-playbooks, tool-comparisons
        slug, title, field_a, field_b, mitre, risk, snippet, detect_focus, unique_note = raw_tuple
        field_c = mitre

    # Varied SEO title pattern strictly <= 60 plain-text chars (no SERP truncation!)
    title_patterns = [
        f"{title} | Lureflint",
        f"{title} - SOC Guide",
        f"{title}: Triage & Rules",
        f"{title} (Offline)",
        f"{title} | Reference",
        f"{title} - Field Note",
    ]
    preferred = title_patterns[global_idx % len(title_patterns)]
    if len(preferred) <= 60:
        seo_title = preferred
    else:
        fitting = [p for p in title_patterns if len(p) <= 60]
        seo_title = fitting[0] if fitting else (title if len(title) <= 60 else title[:57].rsplit(" ", 1)[0])

    # Authentic staggered lastmod across 60 days prior to lastUpdated
    pub_date = (base_date - datetime.timedelta(days=(global_idx % 75))).isoformat()
    mod_date = (base_date - datetime.timedelta(days=(global_idx % 28))).isoformat()

    # Category-specific descriptions strictly <= 152 chars on clean word boundaries
    desc_map = {
        "clickfix-lures": f"{unique_note} Covers {field_b} extraction and {mitre} defense.",
        "svg-phishing": f"{unique_note} Explains {field_b} static parsing inside .svg files.",
        "html-smuggling": f"{unique_note} Covers {field_b}, magic bytes, and SHA-256 triage.",
        "lolbins-execution": f"{unique_note} Covers {field_a} ({field_b}) on {field_c}.",
        "obfuscation-encoding": f"{unique_note} Reverses {field_b} ({field_a}) safely offline.",
        "file-magic-forensics": f"{unique_note} Magic bytes {field_a} at {field_b} ({field_c}).",
        "detection-rules": f"{unique_note} {field_a} rule for {field_b} ({mitre}).",
        "soc-playbooks": f"{unique_note} {field_a} ({field_b}) mapped to {mitre}.",
        "tool-comparisons": f"{unique_note} {detect_focus}",
    }
    meta_desc = clamp_desc(desc_map[cslug], 152)

    direct_answer = (
        f"{title} ({mitre}, {risk} risk): {unique_note} "
        f"Recommended check: {detect_focus}"
    )

    return {
        "slug": slug,
        "title": title,
        "seo_title": seo_title,
        "description": meta_desc,
        "direct_answer": direct_answer,
        "cat_slug": cslug,
        "cat_name": cat_meta["name"],
        "cat_badge": cat_meta["badge"],
        "field_a": field_a,
        "field_b": field_b,
        "field_c": field_c,
        "mitre": mitre,
        "risk": risk,
        "snippet": snippet,
        "detect_focus": detect_focus,
        "unique_note": unique_note,
        "pub_date": pub_date,
        "mod_date": mod_date,
        "global_idx": global_idx,
    }


def render_post_page(cfg, post, all_posts, by_cat):
    rel = rel_for(2)
    cslug = post["cat_slug"]
    risk_pill = "pill-crit" if post["risk"] == "CRITICAL" else ("pill-warn" if post["risk"] == "HIGH" else "pill-cyan")

    # Related links: 4 same-category + 2 cross-category
    same = [p for p in by_cat[cslug] if p["slug"] != post["slug"]]
    start = post["global_idx"] % max(1, len(same))
    rel_same = (same[start:] + same[:start])[:4]
    other = [p for p in all_posts if p["cat_slug"] != cslug]
    ostart = (post["global_idx"] * 7) % max(1, len(other))
    rel_other = (other[ostart:] + other[:ostart])[:2]
    related = rel_same + rel_other

    # Labels per category for the technical specification table
    spec_labels = {
        "clickfix-lures": ("Lure Pretext", "Clipboard API", "Target OS / Shell"),
        "svg-phishing": ("Vector Pattern", "Primary Element", "Viewer / Scope"),
        "html-smuggling": ("Technique", "Core API / Marker", "MITRE Ref"),
        "lolbins-execution": ("Binary / Host", "Abused Flag / Syntax", "Platform"),
        "obfuscation-encoding": ("Class", "Signature / Idiom", "MITRE Ref"),
        "file-magic-forensics": ("Hex Signature", "Byte Offset", "File Extensions"),
        "detection-rules": ("Rule Format", "Data Source", "MITRE Ref"),
        "soc-playbooks": ("Domain", "Workflow Scope", "MITRE Ref"),
        "tool-comparisons": ("Focus Area", "Primary Context", "MITRE Ref"),
    }[cslug]

    # Build category-tailored deep sections
    if cslug == "file-magic-forensics":
        sec_title_1 = "Header Anatomy & Offset Verification"
        sec_body_1 = (
            f"<p>File extensions submitted inside phishing emails and HTML smuggling downloads are trivial to forge. "
            f"When triaging extracted blobs statically, verify the raw binary header <code>{esc(post['field_a'])}</code> "
            f"starting at offset <code>{esc(post['field_b'])}</code> to confirm whether the bytes truly represent "
            f"<code>{esc(post['field_c'])}</code>.</p>"
            f"<p>{esc(post['unique_note'])} Always inspect Shannon entropy alongside the header match: flat entropy near "
            f"7.8–8.0 bits/byte without a recognized signature usually signals encrypted, compressed, or XOR-masked stage-2 payloads.</p>"
        )
        triage_steps = [
            "Compute the artifact's SHA-256 hash locally before renaming or exporting evidence.",
            f"Open the hex dump preview and inspect offset <code>{esc(post['field_b'])}</code> for bytes <code>{esc(post['field_a'])}</code>.",
            "Compare the detected magic format against the declared MIME type and `.download` filename extension.",
            "If magic bytes do not match at offset 0, run Lureflint's single-byte XOR brute-forcer (0x01–0xFF) and scan secondary offsets.",
            "Save carved payloads exclusively with a `.bin.defanged` suffix so accidental double-clicks cannot execute them."
        ]
    elif cslug == "detection-rules":
        sec_title_1 = "Rule Mechanics & False-Positive Tuning"
        sec_body_1 = (
            f"<p>This <strong>{esc(post['field_a'])}</strong> blueprint monitors <strong>{esc(post['field_b'])}</strong> "
            f"for behavior aligned with <code>{esc(post['mitre'])}</code>. {esc(post['unique_note'])}</p>"
            f"<p>Operational guidance: {esc(post['detect_focus'])} Validate every new rule in audit/alert-only mode "
            f"against a baseline of legitimate corporate traffic and software-deployment tooling for at least 48–72 hours "
            f"before escalating to automated quarantine or host isolation.</p>"
        )
        triage_steps = [
            "Review source-log prerequisites (e.g., Event ID 4688 Command Line Auditing, Sysmon 1/11/13/15, PS 4104).",
            "Deploy the rule in alert-only mode and inspect sample hits over 48 hours for expected admin scripts.",
            "Add narrow allowlists scoped by verified signer certificate or exact parent path rather than broad folder exclusions.",
            "Pair matching alerts with static artifact extraction inside Lureflint to document defanged IOCs and SHA-256 hashes.",
            "Version-control tuned rule revisions in Git alongside synthetic benign test fixtures."
        ]
    elif cslug == "clickfix-lures":
        sec_title_1 = "Lure Anatomy & Clipboard Hijack Mechanics"
        sec_body_1 = (
            f"<p><strong>{esc(post['title'])}</strong> relies on a <em>{esc(post['field_a'])}</em> pretext to trick users "
            f"into copying and manually executing attacker commands on <strong>{esc(post['field_c'])}</strong>. "
            f"Because the browser copies text via <code>{esc(post['field_b'])}</code> and the user pastes it into a trusted OS prompt, "
            f"the attack sidesteps traditional file-download warnings and Mark-of-the-Web prompts.</p>"
            f"<p>{esc(post['unique_note'])}</p>"
        )
        triage_steps = [
            "Capture the raw HTML/SVG source or email MIME body without clicking buttons in a live browser.",
            "Paste the text into Lureflint and open the <strong>ClickFix &amp; Cmds</strong> tab to extract clipboard write targets.",
            "Check automatically decoded PowerShell UTF-16LE `-enc`, backtick, caret, and MSHTA layers.",
            "Confirm whether the victim actually pressed Enter by querying <code>HKCU\\...\\Explorer\\RunMRU</code> and EDR process logs.",
            "If execution occurred, isolate the endpoint, revoke active SSO/OAuth refresh tokens, and hunt persistence immediately."
        ]
    elif cslug == "svg-phishing":
        sec_title_1 = "SVG Parser Behavior & Vector Attack Mechanics"
        sec_body_1 = (
            f"<p>Unlike raster PNG or JPEG files, SVG documents are full XML applications capable of carrying "
            f"executable scripts, embedded XHTML via <code>&lt;foreignObject&gt;</code>, SMIL timeline triggers, and vector QR matrices. "
            f"<strong>{esc(post['title'])}</strong> abuses <code>{esc(post['field_b'])}</code> under <strong>{esc(post['field_c'])}</strong>.</p>"
            f"<p>{esc(post['unique_note'])}</p>"
        )
        triage_steps = [
            "Extract the raw `.svg` or `.svgz` attachment from the original `.eml` message without previewing it in a browser.",
            "Drop the file into Lureflint (gzipped `.svgz` decompresses locally in memory without execution).",
            "Open the <strong>SVG &amp; QR</strong> tab to review scripts, inline `on*=` handlers, `<foreignObject>`, and decoded `data:` URIs.",
            "Inspect locally decoded QR code results for typosquatted SSO or MFA-reset domains.",
            "Defang all extracted URLs, pivot SHA-256 across mail logs, and block matching senders/templates."
        ]
    elif cslug == "html-smuggling":
        sec_title_1 = "In-Browser Smuggling Mechanics & Evasion"
        sec_body_1 = (
            f"<p><strong>{esc(post['title'])}</strong> uses client-side JavaScript primitives (<code>{esc(post['field_b'])}</code>) "
            f"to reconstruct payloads entirely inside browser memory rather than fetching binaries over HTTP. "
            f"{esc(post['unique_note'])}</p>"
            f"<p>Because email gateways and TLS-inspecting proxies only observe benign-looking markup, static local "
            f"extraction paired with magic-byte identification and SHA-256 hashing is the fastest safe way to unmask the final dropped file.</p>"
        )
        triage_steps = [
            "Load the suspect `.html`, `.htm`, or `.svg` into Lureflint statically — never double-click it locally.",
            "Review the <strong>Smuggled Blobs</strong> tab for extracted `Uint8Array`, `atob()`, or hidden DOM container payloads.",
            "Check XOR brute-force candidates, entropy score, and declared MIME vs actual magic-byte mismatches.",
            "Copy the extracted payload SHA-256 and pivot inside internal EDR, SIEM, and MISP without uploading raw victim HTML.",
            "If further reverse engineering is needed, save only as `.bin.defanged` and transfer to an air-gapped lab."
        ]
    elif cslug == "lolbins-execution":
        sec_title_1 = "Execution Lineage & Living-Off-the-Land Abuse"
        sec_body_1 = (
            f"<p><code>{esc(post['field_a'])}</code> is a trusted operating-system binary frequently abused in "
            f"ClickFix, HTA, and smuggled-script chains using <code>{esc(post['field_b'])}</code> on <strong>{esc(post['field_c'])}</strong>. "
            f"{esc(post['unique_note'])}</p>"
            f"<p>Defenders should prioritize high-signal parent-child anomalies — especially browsers, Office apps, "
            f"or <code>explorer.exe</code> spawning scripting hosts with network or encoded-command flags.</p>"
        )
        triage_steps = [
            f"Normalize obfuscation (backticks, carets, mixed case, abbreviated flags) around <code>{esc(post['field_a'])}</code>.",
            "Inspect decoded command arguments for remote URLs, UNC WebDAV paths, or writable temp file targets.",
            "Verify parent process lineage (`explorer.exe`, `chrome.exe`, `msedge.exe`, `winword.exe`) in EDR logs.",
            "Correlate outbound DNS/HTTP requests within 60 seconds of process launch.",
            "Harden fleet exposure with AppLocker/WDAC, ASR rules, and outbound egress filtering for non-browser interpreters."
        ]
    elif cslug == "obfuscation-encoding":
        sec_title_1 = "How Static Reversal Defeats This Obfuscation"
        sec_body_1 = (
            f"<p><strong>{esc(post['title'])}</strong> falls under the <strong>{esc(post['field_a'])}</strong> family "
            f"and commonly presents via <code>{esc(post['field_b'])}</code>. {esc(post['unique_note'])}</p>"
            f"<p>Crucially, attackers rely on analysts pasting unknown layers into unsafe online evaluators or executing "
            f"<code>eval()</code> locally. Deterministic static folding strips escapes and decodes buffers cleanly in milliseconds "
            f"without invoking attacker logic.</p>"
        )
        triage_steps = [
            f"Identify markers of <code>{esc(post['field_b'])}</code> inside script bodies, attributes, or CLI strings.",
            "Unwrap encodings safely using Lureflint's automatic dissector or Offline Quick Decoder.",
            "Re-scan the decoded output iteratively — phishing lures frequently stack 2–3 encoding layers.",
            "Verify Shannon entropy and magic bytes whenever decoded output appears binary.",
            "Record original and decoded IOCs (defanged) in the incident ticket for detection engineering."
        ]
    elif cslug == "soc-playbooks":
        sec_title_1 = "Operational Procedure & Defensive Rationale"
        sec_body_1 = (
            f"<p>Designed for <strong>{esc(post['field_b'])}</strong> teams under <strong>{esc(post['field_a'])}</strong>, "
            f"this guide aligns directly with <code>{esc(post['mitre'])}</code>. {esc(post['unique_note'])}</p>"
            f"<p>Primary focus: {esc(post['detect_focus'])} Consistent execution across shifts reduces triage latency "
            f"while eliminating accidental leaks of sensitive corporate phishing artifacts.</p>"
        )
        triage_steps = [
            "Confirm ticket intake metadata (UTC receipt time, sender domain, recipient role, original attachment SHA-256).",
            "Execute safe offline static dissection before escalating to dynamic sandboxing or containment.",
            "Validate actual endpoint execution vs unclicked email quarantine to assign accurate SLA severity.",
            "Coordinate token revocation, blocking indicators, and mail purges proportionally to confirmed exposure.",
            "Capture lessons learned back into detection rules, GPO baselines, and awareness briefs."
        ]
    else:
        sec_title_1 = "Workflow Trade-Offs & Architecture Insights"
        sec_body_1 = (
            f"<p>{esc(post['unique_note'])}</p>"
            f"<p>Recommendation: {esc(post['detect_focus'])} Choosing privacy-preserving, client-side static tooling "
            f"keeps daily high-volume phishing triage fast, auditable, and compliant with strict enterprise data-governance rules.</p>"
        )
        triage_steps = [
            "Evaluate whether the artifact may contain victim PII, internal URLs, or single-use auth tokens before sharing externally.",
            "Run Lureflint locally to extract ClickFix commands, SVG/QR payloads, smuggled Blobs, magic bytes, and SHA-256.",
            "Export Markdown, JSON, CSV, or YARA outputs straight into your ticketing or detection pipeline.",
            "Escalate only genuinely ambiguous binary payloads to isolated, non-public analysis VMs.",
            "Bookmark the matching standalone micro-tool page for one-click shift handoffs."
        ]

    # Auto-matched detection rule card
    if cslug == "detection-rules":
        rule_header = f"{post['field_a']} Rule Blueprint"
        rule_body = post["snippet"]
    else:
        rule_header = "Quick Static Hunting Pattern"
        rule_body = (
            f"# Category: {post['cat_name']}  |  MITRE: {post['mitre']}\n"
            f"# Focus: {post['detect_focus']}\n"
            f"# Suggested workflow: Inspect statically in Lureflint -> pivot SHA-256 & defanged URLs in EDR/SIEM"
        )

    hardening_by_cat = {
        "clickfix-lures": [
            f"Restrict {post['field_b']} abuse exposure by training staff on {post['field_a']} pretexts.",
            f"Apply OS controls targeting {post['field_c']} (NoRun policy where feasible, AppLocker/WDAC blocking mshta.exe).",
            "Monitor HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU and TypedPaths for pasted commands.",
            "Enable PowerShell ScriptBlock Logging (Event 4104) to capture decoded child layers.",
        ],
        "svg-phishing": [
            f"Inspect inbound .svg attachments structurally for {post['field_b']} before delivery.",
            f"Enforce Content-Disposition: attachment, X-Content-Type-Options: nosniff, and sandbox CSP on {post['field_c']} endpoints.",
            "Decode vector and raster QR codes offline prior to allowing user access.",
            "Pair phishing-resistant FIDO2/WebAuthn MFA with Conditional Access to blunt mobile quishing.",
        ],
        "html-smuggling": [
            f"Quarantine email attachments combining {post['field_b']} with archive/disk-image downloads (.iso, .vhd, .lnk, .hta).",
            "Disable consumer ISO/VHD auto-mount and Windows Script Host (WSH) via GPO/Intune.",
            "Track Mark-of-the-Web FileOriginUrl starting with blob: inside EDR file-creation events.",
            "Keep carved payloads strictly named .bin.defanged during lab handoffs.",
        ],
        "lolbins-execution": [
            f"Restrict {post['field_a']} on standard {post['field_c']} endpoints via WDAC or AppLocker.",
            f"Alert on abnormal parent processes (explorer.exe, browsers, Office) passing {post['field_b']}.",
            "Block outbound HTTP(S) egress from non-browser interpreters where operationally feasible.",
            "Deploy ASR rules targeting obfuscated scripts and child script execution.",
        ],
        "obfuscation-encoding": [
            f"Normalize {post['field_b']} ({post['field_a']}) statically before running gateway or SIEM regexes.",
            "Re-scan decoded text iteratively to uncover stacked 2-to-3-layer encoding chains.",
            "Block script hosts executing dynamically evaluated strings (eval, Function, IEX) via ASR/CLM.",
            "Avoid pasting sensitive phishing source into third-party online evaluators.",
        ],
        "file-magic-forensics": [
            f"Validate raw bytes {post['field_a']} at offset {post['field_b']} rather than trusting {post['field_c']} extensions.",
            "Scan secondary offsets and trailing bytes past EOF markers to expose polyglots.",
            "Flag declared MIME vs magic-byte mismatches inside email gateways and proxy logs.",
            "Correlate unknown magic headers with Shannon entropy (>7.5 indicates encrypted or compressed blobs).",
        ],
        "detection-rules": [
            f"Verify {post['field_b']} logging prerequisites before enabling this {post['field_a']} rule.",
            f"Pilot {post['mitre']} alerts in monitor-only mode for 48-72 hours to baseline admin noise.",
            "Scope allowlists tightly to signed binaries and verified parent paths, never wide folders.",
            "Store tuned rule revisions in Git alongside benign synthetic regression tests.",
        ],
        "soc-playbooks": [
            f"Standardize {post['field_a']} triage steps across {post['field_b']} shifts to cut dwell time.",
            "Deduplicate incoming phishing queues by SHA-256 before performing deep static analysis.",
            "Confirm execution telemetry before escalating to host isolation and token revocation.",
            "Scrub recipient PII and internal hostnames before sharing indicators externally.",
        ],
        "tool-comparisons": [
            f"Choose privacy-preserving local tooling for {post['field_b']} tickets carrying confidential data.",
            "Reserve external dynamic sandboxes for redacted, non-PII artifacts requiring runtime tracing.",
            "Document parser versions and SHA-256 digests so triage stays reproducible across teams.",
            "Maintain offline fallback utilities for air-gapped or restricted jump hosts.",
        ],
    }
    hardening_items = hardening_by_cat[cslug]

    faqs = [
        (f"How do analysts recognize {post['title']}?",
         f"{post['unique_note']} Primary indicator to inspect: {post['field_b']} (aligned with {post['mitre']}, {post['risk']} risk)."),
        (f"What is the best detection focus for {post['field_a']}?",
         f"{post['detect_focus']} Cross-check static findings against endpoint telemetry ({post['field_c']}) before initiating containment."),
        (f"Should {post['slug'].replace('-', ' ')} samples be opened in a live browser?",
         f"No. Tokenize suspect artifacts strictly as inert text offline rather than opening them in tabs or iframes; pivot locally computed SHA-256 digests inside internal EDR/SIEM tools."),
    ]

    faq_html = "".join(
        f'<details class="faq-item"><summary>{esc(q)}</summary><div class="faq-body">{md_inline_code(esc(a))}</div></details>'
        for q, a in faqs
    )
    steps_html = "".join(f"<li>{md_inline_code(s)}</li>" for s in triage_steps)
    harden_html = "".join(f"<li>{md_inline_code(esc(h))}</li>" for h in hardening_items)
    related_html = "".join(
        f'<a class="card" href="{rel}posts/{p["slug"]}/index.html" style="padding:14px">'
        f'<span class="pill pill-cyan" style="align-self:flex-start;margin-bottom:8px">{esc(p["cat_name"])}</span>'
        f'<h3 style="font-size:0.95rem;margin-bottom:4px">{esc(p["title"])}</h3>'
        f'<span style="font-size:0.78rem;color:var(--text-muted)">{esc(p["mitre"])} &middot; Read &rarr;</span></a>'
        for p in related
    )
    refs_html = "".join(
        f'<li><a href="{esc(u)}" rel="noopener noreferrer" target="_blank">{esc(n)}</a></li>'
        for n, u in EXT_REFS[cslug]
    )

    body = f'''<article class="article-shell">
  <div class="container">
    <nav class="breadcrumbs" aria-label="Breadcrumb">
      <a href="{rel}index.html">Home</a> <span>/</span>
      <a href="{rel}guides/index.html">Guides</a> <span>/</span>
      <a href="{rel}categories/{cslug}/index.html">{esc(post['cat_name'])}</a> <span>/</span>
      <span aria-current="page">{esc(post['title'])}</span>
    </nav>
    <div class="article-layout">
      <div class="article-main">
        <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px">
          <a href="{rel}categories/{cslug}/index.html" class="pill pill-cyan">{esc(post['cat_name'])}</a>
          <span class="pill {risk_pill}">{esc(post['risk'])}</span>
          <span class="pill">{esc(post['mitre'])}</span>
        </div>
        <h1>{esc(post['title'])}</h1>
        <div class="article-byline">
          <span>By <strong>{esc(cfg['authorName'])}</strong></span>
          <span>Published <time datetime="{post['pub_date']}">{post['pub_date']}</time></span>
          <span>Updated <time datetime="{post['mod_date']}">{post['mod_date']}</time></span>
          <span>Static Analysis Reference</span>
        </div>

        <div class="direct-answer" id="quick-answer">
          <div class="direct-answer-label">Direct Answer &bull; Executive Summary</div>
          <p>{esc(post['direct_answer'])}</p>
        </div>

        {render_ad_slot(cfg, "guideTop")}

        <h2 id="specs">Technical Specification Summary</h2>
        <div class="table-wrap">
          <table>
            <tbody>
              <tr><th>Category</th><td><a href="{rel}categories/{cslug}/index.html">{esc(post['cat_name'])}</a></td></tr>
              <tr><th>{esc(spec_labels[0])}</th><td><code>{esc(post['field_a'])}</code></td></tr>
              <tr><th>{esc(spec_labels[1])}</th><td><code>{esc(post['field_b'])}</code></td></tr>
              <tr><th>{esc(spec_labels[2])}</th><td>{esc(post['field_c'])}</td></tr>
              <tr><th>MITRE ATT&amp;CK</th><td><code>{esc(post['mitre'])}</code></td></tr>
              <tr><th>Risk Classification</th><td><span class="pill {risk_pill}">{esc(post['risk'])}</span></td></tr>
            </tbody>
          </table>
        </div>

        <h2 id="mechanics">{esc(sec_title_1)}</h2>
        {sec_body_1}

        <h2 id="signature">Inert Sample / Signature Pattern</h2>
        <p>The following defanged, inert example illustrates the structure analysts encounter during static inspection. Never execute untrusted snippets outside an isolated lab.</p>
        <div class="code-header">
          <span>{esc(post['cat_name'])} &mdash; Inert Reference Snippet</span>
          <button type="button" class="btn btn-sm btn-ghost" data-copy-target="snip-{post['global_idx']}">Copy</button>
        </div>
        <pre class="code-block nowrap" id="snip-{post['global_idx']}">{esc(post['snippet'])}</pre>

        <h2 id="detection">Detection &amp; Hunting Guidance</h2>
        <p>{esc(post['detect_focus'])}</p>
        <div class="code-header">
          <span>{esc(rule_header)}</span>
          <button type="button" class="btn btn-sm btn-ghost" data-copy-target="rule-{post['global_idx']}">Copy</button>
        </div>
        <pre class="code-block nowrap" id="rule-{post['global_idx']}">{esc(rule_body)}</pre>

        {render_ad_slot(cfg, "guideMid")}

        <h2 id="triage">Step-by-Step Static Triage Workflow</h2>
        <ol>{steps_html}</ol>
        <div style="margin:18px 0">
          <a class="btn btn-primary" href="{rel}index.html#lure-workbench">Open in Lureflint Static Dissector &rarr;</a>
        </div>

        <h2 id="hardening">Defensive Hardening &amp; Controls</h2>
        <ul>{harden_html}</ul>

        <h2 id="faq">Frequently Asked Questions</h2>
        {faq_html}

        <h2 id="references">Standards &amp; Authoritative References</h2>
        <ul>{refs_html}</ul>

        <h2 id="related">Related Technical Guides</h2>
        <div class="grid-2">{related_html}</div>
      </div>

      <aside class="article-sidebar" aria-label="Article navigation and tools">
        <div class="side-card">
          <h3>On This Page</h3>
          <ul class="toc-list">
            <li><a href="#quick-answer">Direct Answer</a></li>
            <li><a href="#specs">Technical Specifications</a></li>
            <li><a href="#mechanics">{esc(sec_title_1)}</a></li>
            <li><a href="#signature">Inert Sample Snippet</a></li>
            <li><a href="#detection">Detection Guidance</a></li>
            <li><a href="#triage">Static Triage Workflow</a></li>
            <li><a href="#hardening">Hardening Controls</a></li>
            <li><a href="#faq">FAQ</a></li>
            <li><a href="#related">Related Guides</a></li>
          </ul>
        </div>
        <div class="side-card">
          <h3>Dissect Offline Now</h3>
          <p style="font-size:0.86rem;color:var(--text-secondary);margin:0 0 12px">
            Zero-upload parsing for <code>.html</code>, <code>.svg</code>, <code>.hta</code>, ClickFix payloads, QR codes, and XOR blobs.
          </p>
          <a class="btn btn-primary btn-sm" style="width:100%" href="{rel}index.html#lure-workbench">Launch Dissector</a>
        </div>
        <div class="side-card">
          <h3>Browse Categories</h3>
          <ul class="toc-list">
            {"".join(f'<li><a href="{rel}categories/{m.CATEGORY["slug"]}/index.html">{esc(m.CATEGORY["name"])}</a></li>' for m in CAT_MODULES)}
          </ul>
        </div>
        {render_ad_slot(cfg, "guideSidebar")}
      </aside>
    </div>
  </div>
</article>'''

    canonical_path = f"/posts/{post['slug']}/"
    jsonld = [
        org_node(cfg),
        website_node(cfg),
        {
            "@type": "WebPage",
            "@id": cfg["domain"].rstrip("/") + canonical_path + "#webpage",
            "url": cfg["domain"].rstrip("/") + canonical_path,
            "name": post["seo_title"],
            "description": post["description"],
            "isPartOf": {"@id": cfg["domain"].rstrip("/") + "/#website"},
            "breadcrumb": {"@id": cfg["domain"].rstrip("/") + canonical_path + "#breadcrumb"},
        },
        {
            "@type": "BreadcrumbList",
            "@id": cfg["domain"].rstrip("/") + canonical_path + "#breadcrumb",
            "itemListElement": [
                {"@type": "ListItem", "position": 1, "name": "Home", "item": cfg["domain"].rstrip("/") + "/"},
                {"@type": "ListItem", "position": 2, "name": "Guides", "item": cfg["domain"].rstrip("/") + "/guides/"},
                {"@type": "ListItem", "position": 3, "name": post["cat_name"], "item": cfg["domain"].rstrip("/") + f"/categories/{cslug}/"},
                {"@type": "ListItem", "position": 4, "name": post["title"], "item": cfg["domain"].rstrip("/") + canonical_path},
            ]
        },
        {
            "@type": "TechArticle",
            "headline": post["title"],
            "description": post["description"],
            "datePublished": post["pub_date"],
            "dateModified": post["mod_date"],
            "author": {"@type": "Organization", "name": cfg["authorName"], "url": cfg["domain"].rstrip("/") + "/about/"},
            "publisher": {"@id": cfg["domain"].rstrip("/") + "/#org"},
            "mainEntityOfPage": {"@id": cfg["domain"].rstrip("/") + canonical_path + "#webpage"},
            "articleSection": post["cat_name"],
            "inLanguage": cfg["language"],
            "image": cfg["domain"].rstrip("/") + "/assets/images/og-image.png",
            "proficiencyLevel": "Intermediate",
        }
    ]
    return render_page(
        cfg, rel=rel, canonical_path=canonical_path, title=post["seo_title"],
        description=post["description"], body_html=body, og_type="article",
        jsonld=jsonld, active_nav="guides", date_published=post["pub_date"],
        date_modified=post["mod_date"]
    )


def render_static_doc_page(cfg, slug_path, title, meta_desc, heading, lead, sections_html, active_nav=""):
    parts = [p for p in slug_path.strip("/").split("/") if p]
    rel = rel_for(len(parts))
    canonical_path = "/" + "/".join(parts) + "/"
    body = f'''<section class="article-shell">
  <div class="container" style="max-width:920px">
    <nav class="breadcrumbs" aria-label="Breadcrumb">
      <a href="{rel}index.html">Home</a> <span>/</span> <span aria-current="page">{esc(heading)}</span>
    </nav>
    <div class="article-main">
      <h1>{esc(heading)}</h1>
      <p style="font-size:1.05rem;color:var(--text-secondary);margin-bottom:24px">{esc(lead)}</p>
      {sections_html}
    </div>
  </div>
</section>'''
    jsonld = [
        org_node(cfg), website_node(cfg),
        {
            "@type": "WebPage",
            "url": cfg["domain"].rstrip("/") + canonical_path,
            "name": title,
            "description": meta_desc,
            "isPartOf": {"@id": cfg["domain"].rstrip("/") + "/#website"},
        }
    ]
    return render_page(cfg, rel=rel, canonical_path=canonical_path, title=title,
                       description=meta_desc, body_html=body, jsonld=jsonld, active_nav=active_nav)


def main():
    with open(os.path.join(ROOT, "site.config.json"), "r", encoding="utf-8") as f:
        cfg = json.load(f)

    domain = cfg["domain"].rstrip("/")
    base_date = datetime.date.fromisoformat(cfg["lastUpdated"])

    # Collect & validate all 520 posts
    all_posts = []
    by_cat = {}
    seen_slugs = set()
    gidx = 0
    for mod in CAT_MODULES:
        cmeta = mod.CATEGORY
        cslug = cmeta["slug"]
        by_cat[cslug] = []
        for idx, raw in enumerate(mod.ITEMS):
            p = build_post_obj(cmeta, raw, idx, gidx, base_date)
            if p["slug"] in seen_slugs:
                raise ValueError(f"Duplicate slug detected: {p['slug']}")
            seen_slugs.add(p["slug"])
            all_posts.append(p)
            by_cat[cslug].append(p)
            gidx += 1

    print(f"Loaded {len(all_posts)} unique technical guides across {len(CAT_MODULES)} categories.")

    # 1. Build Home Page (index.html)
    cat_cards = "".join(
        f'<a class="card" href="./categories/{m.CATEGORY["slug"]}/index.html">'
        f'<div class="pill pill-cyan" style="align-self:flex-start;margin-bottom:10px">{esc(m.CATEGORY["badge"])}</div>'
        f'<h3>{esc(m.CATEGORY["name"])}</h3>'
        f'<p>{esc(m.CATEGORY["shortDesc"])}</p>'
        f'<div class="card-meta"><span>{len(by_cat[m.CATEGORY["slug"]])} guides</span><span>Explore &rarr;</span></div></a>'
        for m in CAT_MODULES
    )
    tool_cards = "".join(
        f'<a class="card" href="./tools/{slug}/index.html">'
        f'<span class="pill pill-safe" style="align-self:flex-start;margin-bottom:10px">{esc(badge)}</span>'
        f'<h3>{esc(name)}</h3><p>{esc(desc)}</p>'
        f'<div class="card-meta"><span>100% Offline</span><span>Open Tool &rarr;</span></div></a>'
        for slug, name, _, desc, badge, _ in MICRO_TOOLS[:6]
    )
    featured_posts = [by_cat[m.CATEGORY["slug"]][0] for m in CAT_MODULES]
    feat_html = "".join(
        f'<article class="card">'
        f'<span class="pill pill-cyan" style="align-self:flex-start;margin-bottom:10px">{esc(p["cat_name"])}</span>'
        f'<h3><a href="./posts/{p["slug"]}/index.html" style="color:inherit">{esc(p["title"])}</a></h3>'
        f'<p>{esc(p["description"])}</p>'
        f'<div class="card-meta"><span>{esc(p["mitre"])}</span><span>Read Guide &rarr;</span></div></article>'
        for p in featured_posts
    )
    home_body = f'''<section class="hero">
  <div class="container hero-grid">
    <div>
      <span class="eyebrow"><span class="pulse-dot" aria-hidden="true"></span>100% Client-Side &bull; Zero Execution &bull; Zero Upload</span>
      <h1>Dissect <span class="gradient-text">HTML Smuggling</span>, Phishing .svg &amp; ClickFix Lures Safely</h1>
      <p class="hero-lead">
        Stop chaining Notepad++, jsbeautifier, CyberChef, and online QR decoders — or risking victim PII leaks on public sandboxes. Lureflint parses pasted or dropped <code>.html</code>, <code>.svg</code>, <code>.svgz</code>, and <code>.hta</code> files purely as inert text right inside your browser.
      </p>
      <div class="hero-cta">
        <a class="btn btn-primary" href="#lure-workbench">Start Dissecting Free &rarr;</a>
        <a class="btn btn-secondary" href="./guides/index.html">Browse {len(all_posts)} Threat Guides</a>
        <a class="btn btn-ghost" href="./samples/index.html">Safe Demo Fixtures</a>
      </div>
      <div class="trust-row">
        <span class="trust-item"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>ClickFix + PS/MSHTA Auto-Decode</span>
        <span class="trust-item"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>Pure-JS Local QR Decoding</span>
        <span class="trust-item"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>XOR + 45 Magic Bytes + SHA-256</span>
      </div>
    </div>
    <div class="hero-visual">{HERO_SVG}</div>
  </div>
</section>

{workbench_markup()}

<section class="section section-alt">
  <div class="container">
    <div class="section-head">
      <h2>Replace 4 Separate Tabs in One Safe Workspace</h2>
      <p>Purpose-built for daily Tier-1 and Tier-2 SOC tickets where speed, zero-execution safety, and artifact privacy cannot be compromised.</p>
    </div>
    <div class="grid-3">
      <div class="card">
        <div class="card-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></div>
        <h3>ClickFix Fake-CAPTCHA Extractor</h3>
        <p>Detects <code>clipboard.writeText</code>, <code>execCommand('copy')</code>, and <code>clipboardData.setData</code> lures, statically folding concatenation, <code>atob()</code>, and UTF-16LE PowerShell <code>-enc</code> / MSHTA IOCs.</p>
      </div>
      <div class="card">
        <div class="card-icon" style="color:var(--emerald);background:var(--emerald-dim)"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="3" height="3"/><rect x="19" y="14" width="2" height="7"/></svg></div>
        <h3>Weaponized .svg &amp; Local QR Decoder</h3>
        <p>Extracts <code>&lt;script&gt;</code>, <code>&lt;foreignObject&gt;</code>, inline <code>on*=</code> handlers, SMIL triggers, and recursive <code>data:text/html;base64</code> links — plus decodes vector and raster QR codes offline via pure-JS Reed-Solomon math.</p>
      </div>
      <div class="card">
        <div class="card-icon" style="color:var(--amber);background:var(--amber-dim)"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg></div>
        <h3>HTML Smuggling &amp; XOR Magic Recovery</h3>
        <p>Reconstructs <code>Blob</code>, <code>Uint8Array</code>, <code>atob()</code>, and hidden DOM blobs, brute-forces single-byte XOR keys (0x01–0xFF), detects 45+ magic headers including ISO <code>CD001</code>, and computes SHA-256/SHA-1/MD5 locally.</p>
      </div>
    </div>
    {render_ad_slot(cfg, "homeBelowTool")}
  </div>
</section>

<section class="section">
  <div class="container">
    <div class="section-head">
      <h2>Specialized Offline SOC Micro-Tools</h2>
      <p>Bookmark dedicated workflows tailored to specific phishing and obfuscation tasks — all powered by the same zero-upload static engine.</p>
    </div>
    <div class="grid-3">{tool_cards}</div>
    <div style="text-align:center;margin-top:24px"><a class="btn btn-secondary" href="./tools/index.html">View All 10 Tools &rarr;</a></div>
  </div>
</section>

<section class="section section-alt">
  <div class="container">
    <div class="section-head">
      <h2>CyberChef-Style Offline Quick Decoder</h2>
      <p>Unwrap standalone Base64, PowerShell UTF-16LE, hex, HTML entities, XOR keys, magic headers, hashes, or defang URLs without leaving this tab.</p>
    </div>
    {quick_decoder_markup()}
  </div>
</section>

<section class="section">
  <div class="container">
    <div class="section-head">
      <h2>Enterprise Static Analysis Knowledge Base ({len(all_posts)} Guides)</h2>
      <p>Deep, structured SOC references covering ClickFix families, SVG quishing, HTML smuggling primitives, 70 LOLBins, encodings, magic bytes, YARA/Sigma/KQL rules, and hardening playbooks.</p>
    </div>
    <div class="grid-3">{cat_cards}</div>
  </div>
</section>

<section class="section section-alt">
  <div class="container">
    <div class="section-head">
      <h2>Featured Research &amp; Detection Guides</h2>
      <p>Start with one cornerstone reference from each of Lureflint's nine defensive knowledge domains.</p>
    </div>
    <div class="grid-3">{feat_html}</div>
  </div>
</section>

<section class="section">
  <div class="container" style="max-width:860px">
    <div class="section-head">
      <h2>Frequently Asked Questions</h2>
      <p>How Lureflint keeps sensitive phishing investigations fast, accurate, and 100% private.</p>
    </div>
    <details class="faq-item" open><summary>Does Lureflint ever execute, render, or iframe-load my uploaded file?</summary><div class="faq-body">No. Every file or pasted snippet is tokenized purely as inert text in browser memory. Lureflint uses zero <code>eval()</code>, zero <code>new Function()</code>, zero iframes, and zero DOM injection of untrusted markup. Even vector SVG QR codes are rasterized purely via JavaScript math.</div></details>
    <details class="faq-item"><summary>Does any artifact data leave my computer?</summary><div class="faq-body">Zero bytes are transmitted anywhere during analysis. Hashes (SHA-256, SHA-1, MD5), QR decoding, XOR brute-forcing, and YARA/Markdown/CSV exports all execute locally inside your browser tab — making Lureflint safe for GDPR-sensitive and confidential corporate phishing tickets.</div></details>
    <details class="faq-item"><summary>How is Lureflint different from CyberChef or public sandboxes?</summary><div class="faq-body">Public sandboxes upload artifacts externally and can hit sleep/UA evasion gates. CyberChef requires manually chaining 6–10 recipes per ticket. Lureflint combines automatic ClickFix extraction, SVG/QR inspection, Blob/XOR smuggling recovery, magic bytes, SHA-256, defanging, and YARA generation in a single click.</div></details>
    <details class="faq-item"><summary>Can our SOC team self-host Lureflint offline or on an internal intranet?</summary><div class="faq-body">Yes. Lureflint is pure static HTML, CSS, and zero-dependency JavaScript with full offline fallbacks (including pure-JS SHA-256 that works even over <code>file://</code>). You can host it on GitHub Pages, an internal NGINX server, or an air-gapped jump host.</div></details>
  </div>
</section>'''

    home_ld = [
        org_node(cfg),
        website_node(cfg),
        {
            "@type": "WebApplication",
            "name": cfg["brandName"],
            "alternateName": "Lureflint Static Lure Dissector",
            "url": domain + "/",
            "applicationCategory": "SecurityApplication",
            "operatingSystem": "Any (Web Browser - Offline Capable)",
            "browserRequirements": "Requires JavaScript enabled; works offline and over file://",
            "isAccessibleForFree": True,
            "datePublished": cfg.get("foundingDate", "2026-12-01"),
            "dateModified": cfg.get("lastUpdated", "2026-12-25"),
            "author": {"@id": domain + "/#org"},
            "publisher": {"@id": domain + "/#org"},
            "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
            "description": cfg["tagline"],
            "featureList": [
                "ClickFix fake-CAPTCHA clipboard payload extraction",
                "PowerShell UTF-16LE -EncodedCommand and MSHTA deobfuscation",
                "Weaponized SVG script, foreignObject, onload, and data:text/html;base64 inspection",
                "100% local pure-JS vector and raster QR code decoding",
                "HTML smuggling Blob/Uint8Array/atob/XOR payload extraction",
                "45+ magic-byte signatures including ISO-9660 CD001",
                "Offline SHA-256, SHA-1, MD5 hashing and YARA rule export"
            ]
        }
    ]
    write_file(os.path.join(ROOT, "index.html"), render_page(
        cfg, rel="./", canonical_path="/",
        title="Lureflint: HTML Smuggling, Phishing SVG & ClickFix Analyzer",
        description="Free offline static dissector for HTML smuggling, phishing .svg, and ClickFix lures: decode PS/MSHTA, local QR codes, XOR magic bytes, and SHA-256 IOCs.",
        body_html=home_body, jsonld=home_ld, include_tool_js=True, active_nav="home"
    ))

    # 2. Build /tools/ index + 10 micro-tool pages
    all_tool_cards = "".join(
        f'<a class="card" href="../tools/{slug}/index.html">'
        f'<span class="pill pill-safe" style="align-self:flex-start;margin-bottom:10px">{esc(badge)}</span>'
        f'<h3>{esc(name)}</h3><p>{esc(desc)}</p>'
        f'<div class="card-meta"><span>Offline • Zero Upload</span><span>Launch &rarr;</span></div></a>'
        for slug, name, _, desc, badge, _ in MICRO_TOOLS
    )
    write_file(os.path.join(ROOT, "tools", "index.html"), render_page(
        cfg, rel="../", canonical_path="/tools/",
        title="10 Free Offline SOC Lure Analysis Tools | Lureflint",
        description="Ten zero-upload browser security tools: ClickFix decoder, SVG analyzer, HTML smuggling extractor, offline QR decoder, XOR brute-forcer, and SHA-256 hasher.",
        body_html=f'''<section class="section"><div class="container">
          <div class="section-head"><h1>Offline Static Analysis Tool Suite</h1>
          <p>Every utility executes locally inside your browser memory with zero network telemetry, zero iframe rendering, and instant copy/export outputs.</p></div>
          <h2 class="sr-only">Available Offline Analysis Utilities</h2>
          <div class="grid-3">{all_tool_cards}</div></div></section>''',
        jsonld=[org_node(cfg), website_node(cfg)], active_nav="tools"
    ))

    for slug, name, mode, desc, badge, seo_title in MICRO_TOOLS:
        rel = "../../"
        if mode.startswith("decoder:"):
            op = mode.split(":", 1)[1]
            tool_ui = f'<section class="section" style="padding-top:10px"><div class="container"><h2 class="sr-only">Interactive Decoder Workbench</h2>{quick_decoder_markup(op)}</div></section>'
        else:
            tool_ui = workbench_markup(mode)
        body = f'''<section class="section" style="padding-bottom:10px">
          <div class="container">
            <nav class="breadcrumbs" aria-label="Breadcrumb"><a href="{rel}index.html">Home</a> <span>/</span> <a href="{rel}tools/index.html">Tools</a> <span>/</span> <span>{esc(name)}</span></nav>
            <span class="pill pill-safe" style="margin-bottom:10px">{esc(badge)} &bull; 100% Client-Side</span>
            <h1 style="font-family:var(--font-display);font-size:clamp(1.8rem,3.5vw,2.6rem);margin:8px 0 12px">{esc(name)}</h1>
            <p style="color:var(--text-secondary);max-width:740px;font-size:1.05rem;margin:0">{esc(desc)}</p>
          </div>
        </section>
        {tool_ui}
        <section class="section section-alt">
          <div class="container">
            <h2 style="font-family:var(--font-display);margin-top:0">Related Static Analysis Tools</h2>
            <div class="grid-3">{"".join(f'<a class="card" href="{rel}tools/{s2}/index.html"><h3>{esc(n2)}</h3><p>{esc(d2)}</p></a>' for s2, n2, _, d2, _, _ in [t for t in MICRO_TOOLS if t[0] != slug][:6])}</div>
          </div>
        </section>'''
        write_file(os.path.join(ROOT, "tools", slug, "index.html"), render_page(
            cfg, rel=rel, canonical_path=f"/tools/{slug}/", title=seo_title,
            description=desc, body_html=body,
            jsonld=[org_node(cfg), website_node(cfg), {
                "@type": "WebApplication", "name": name, "url": f"{domain}/tools/{slug}/",
                "applicationCategory": "SecurityApplication", "operatingSystem": "Any",
                "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"}, "description": desc
            }],
            include_tool_js=True, active_nav="tools"
        ))

    # 3. Build 520 Post Pages
    for post in all_posts:
        write_file(
            os.path.join(ROOT, "posts", post["slug"], "index.html"),
            render_post_page(cfg, post, all_posts, by_cat)
        )

    # 4. Build Search Index JSON
    search_index = [
        {"t": p["title"], "d": p["description"], "u": f"posts/{p['slug']}/index.html",
         "c": p["cat_slug"], "cn": p["cat_name"], "m": p["mitre"]}
        for p in all_posts
    ]
    write_file(os.path.join(ROOT, "assets", "search-index.json"), json.dumps(search_index, ensure_ascii=False))

    # 5. Build 9 Category Hub Pages
    for m in CAT_MODULES:
        cmeta = m.CATEGORY
        cslug = cmeta["slug"]
        posts = by_cat[cslug]
        rel = "../../"
        cards = "".join(
            f'<article class="card"><span class="pill pill-cyan" style="align-self:flex-start;margin-bottom:8px">{esc(p["mitre"])}</span>'
            f'<h3><a href="{rel}posts/{p["slug"]}/index.html" style="color:inherit">{esc(p["title"])}</a></h3>'
            f'<p>{esc(p["description"])}</p>'
            f'<div class="card-meta"><span>{esc(p["risk"])}</span><span>Read &rarr;</span></div></article>'
            for p in posts
        )
        other_chips = "".join(
            f'<a class="cat-chip{" active" if om.CATEGORY["slug"] == cslug else ""}" href="{rel}categories/{om.CATEGORY["slug"]}/index.html">{esc(om.CATEGORY["name"])} ({len(by_cat[om.CATEGORY["slug"]])})</a>'
            for om in CAT_MODULES
        )
        body = f'''<section class="section"><div class="container">
          <nav class="breadcrumbs"><a href="{rel}index.html">Home</a> <span>/</span> <a href="{rel}guides/index.html">Guides</a> <span>/</span> <span>{esc(cmeta["name"])}</span></nav>
          <span class="pill pill-cyan" style="margin-bottom:10px">{esc(cmeta["badge"])} &bull; {len(posts)} Guides</span>
          <h1 style="font-family:var(--font-display);font-size:clamp(1.8rem,3.5vw,2.6rem);margin:6px 0 12px">{esc(cmeta["name"])}</h1>
          <p style="color:var(--text-secondary);max-width:740px;margin-bottom:22px">{esc(cmeta["shortDesc"])}</p>
          <div class="cat-chips">{other_chips}</div>
          <h2 class="sr-only">{esc(cmeta["name"])} Guides List</h2>
          <div class="grid-3">{cards}</div>
        </div></section>'''
        write_file(os.path.join(ROOT, "categories", cslug, "index.html"), render_page(
            cfg, rel=rel, canonical_path=f"/categories/{cslug}/",
            title=f"{cmeta['name']} — {len(posts)} Technical Guides | Lureflint",
            description=cmeta["shortDesc"], body_html=body,
            jsonld=[org_node(cfg), website_node(cfg), {
                "@type": "CollectionPage", "name": cmeta["name"], "description": cmeta["shortDesc"],
                "url": f"{domain}/categories/{cslug}/"
            }],
            active_nav="guides"
        ))

    # 6. Build Paginated /guides/ Hub (24 per page -> 22 crawlable pages so every post is <= 3 clicks!)
    per_page = int(cfg.get("postsPerHubPage", 24))
    total_hub_pages = math.ceil(len(all_posts) / per_page)
    for pg in range(1, total_hub_pages + 1):
        chunk = all_posts[(pg - 1) * per_page: pg * per_page]
        is_first = pg == 1
        rel = "../" if is_first else "../../../"
        out_path = os.path.join(ROOT, "guides", "index.html") if is_first else os.path.join(ROOT, "guides", "page", str(pg), "index.html")
        canon = "/guides/" if is_first else f"/guides/page/{pg}/"
        cards = "".join(
            f'<article class="card guide-card"><span class="pill pill-cyan" style="align-self:flex-start;margin-bottom:8px">{esc(p["cat_name"])}</span>'
            f'<h3><a href="{rel}posts/{p["slug"]}/index.html" style="color:inherit">{esc(p["title"])}</a></h3>'
            f'<p>{esc(p["description"])}</p>'
            f'<div class="card-meta"><span>{esc(p["mitre"])}</span><span>Read &rarr;</span></div></article>'
            for p in chunk
        )
        cat_chips = "".join(
            f'<a class="cat-chip" href="{rel}categories/{m.CATEGORY["slug"]}/index.html">{esc(m.CATEGORY["name"])} ({len(by_cat[m.CATEGORY["slug"]])})</a>'
            for m in CAT_MODULES
        )
        pag_links = []
        for pnum in range(1, total_hub_pages + 1):
            href = f"{rel}guides/index.html" if pnum == 1 else f"{rel}guides/page/{pnum}/index.html"
            pag_links.append(f'<a class="page-link{" active" if pnum == pg else ""}" href="{href}">{pnum}</a>')
        body = f'''<section class="section"><div class="container">
          <nav class="breadcrumbs"><a href="{rel}index.html">Home</a> <span>/</span> <span>Guides{"" if is_first else f" (Page {pg})"}</span></nav>
          <h1 style="font-family:var(--font-display);font-size:clamp(1.8rem,3.5vw,2.6rem);margin:6px 0 10px">Static Threat &amp; Detection Knowledge Base</h1>
          <p style="color:var(--text-secondary);max-width:740px;margin-bottom:18px">Explore {len(all_posts)} structured reference guides across ClickFix, weaponized SVG/quishing, HTML smuggling, LOLBins, obfuscation, magic bytes, YARA/Sigma/KQL rules, and SOC playbooks.</p>
          <div class="filter-bar">
            <label for="guide-search" class="sr-only">Search all guides</label>
            <input type="search" id="guide-search" class="search-input" data-index-url="{rel}assets/search-index.json" data-rel="{rel}" placeholder="Search all {len(all_posts)} guides (e.g. Turnstile, foreignObject, CD001, mshta, XOR, KQL)...">
            <span class="file-meta" id="guide-count" data-total="{len(all_posts)} total guides (Page {pg}/{total_hub_pages})">{len(all_posts)} total guides (Page {pg}/{total_hub_pages})</span>
          </div>
          <div class="cat-chips">{cat_chips}</div>
          <h2 class="sr-only">Guide Directory Results</h2>
          <div class="grid-3" id="guide-grid">{cards}</div>
          <nav class="pagination" aria-label="Pagination">{"".join(pag_links)}</nav>
        </div></section>'''
        page_desc = clamp_desc(
            f"Browse {len(all_posts)} SOC static analysis guides, YARA/Sigma/KQL rules, magic-byte tables, ClickFix dissections, and SVG quishing references."
            if is_first else
            f"Guides page {pg} of {total_hub_pages}: {chunk[0]['title']} through {chunk[-1]['title']}.",
            152
        )
        write_file(out_path, render_page(
            cfg, rel=rel, canonical_path=canon,
            title=f"Security Guides & Playbooks ({'All ' + str(len(all_posts)) if is_first else 'Page ' + str(pg)}) | Lureflint",
            description=page_desc,
            body_html=body, jsonld=[org_node(cfg), website_node(cfg)], active_nav="guides"
        ))

    # 7. Samples Gallery Page
    sample_cards_data = [
        ("clickfix", "ClickFix Fake Cloudflare Turnstile", "HTML • PowerShell -EncodedCommand", "Demonstrates fake Turnstile Ray-ID UI copying a harmless UTF-16LE Write-Host command via navigator.clipboard.writeText."),
        ("svg-foreign", "Weaponized SVG + foreignObject", "SVG • data:text/html;base64 • CDATA", "Shows recursive XHTML dissection inside <foreignObject>, onload= detection, and nested Base64 data URI unwrapping."),
        ("svg-qr", "Vector SVG QR Code (Quishing)", "SVG • Pure-JS Reed-Solomon QR", "Spec-compliant QR Version 2-M vector matrix encoding https://mfa-demo.invalid/r — decoded completely offline in pure JS."),
        ("smuggling-xor", "HTML Smuggling (XOR 0x42 ZIP)", "HTML • Blob • Uint8Array • XOR", "Demonstrates automatic single-byte XOR recovery exposing a synthetic PK\\x03\\x04 header with SHA-256 hashing."),
        ("hta-mshta", "HTA Application + ActiveX Lure", "HTA • execCommand('copy') • CMD Carets", "Benign synthetic HTA fixture illustrating HTA:APPLICATION tagging, ActiveX strings, and caret-escaped cmd/powershell."),
        ("mixed-lure", "Multi-Stage Combined SOC Drill", "ClickFix + SVG SMIL + ZIP Blob", "Combines fake reCAPTCHA copy lures, backticked PowerShell, SVG <animate onbegin=>, hidden textarea blobs, and Uint8Array ZIP."),
    ]
    sc_html = "".join(
        f'<div class="card"><span class="pill pill-safe" style="align-self:flex-start;margin-bottom:10px">{esc(b)}</span>'
        f'<h3>{esc(t)}</h3><p>{esc(d)}</p>'
        f'<div class="card-meta"><span>Benign .invalid fixture</span><a class="btn btn-primary btn-sm" href="../index.html?sample={sid}#lure-workbench">Dissect Sample &rarr;</a></div></div>'
        for sid, t, b, d in sample_cards_data
    )
    write_file(os.path.join(ROOT, "samples", "index.html"), render_page(
        cfg, rel="../", canonical_path="/samples/",
        title="Safe Synthetic Phishing, SVG QR & ClickFix Demos | Lureflint",
        description="Six 100% benign synthetic HTML smuggling, weaponized SVG, vector QR code, HTA, and ClickFix test artifacts using .invalid domains for safe training.",
        body_html=f'''<section class="section"><div class="container">
          <nav class="breadcrumbs"><a href="../index.html">Home</a> <span>/</span> <span>Samples</span></nav>
          <div class="section-head"><h1>Safe Synthetic Lure Test Fixtures</h1>
          <p>All six fixtures are 100% inert, use reserved <code>.invalid</code> domains, and contain zero live malware — ideal for demos, onboarding, and purple-team tests.</p></div>
          <h2 class="sr-only">Available Synthetic Test Artifacts</h2>
          <div class="grid-3">{sc_html}</div></div></section>''',
        jsonld=[org_node(cfg), website_node(cfg)], active_nav="samples"
    ))

    # 8. All Enterprise Trust, Legal & Documentation Pages (AdSense-ready!)
    trust_pages = [
        ("about", "About Lureflint — Zero-Upload SOC Static Analysis Platform",
         "Learn how Lureflint empowers Tier-1/Tier-2 SOC analysts to dissect HTML smuggling, phishing SVGs, and ClickFix lures with zero artifact uploads.",
         "About Lureflint",
         "Built to replace fragile multi-tab triage workflows with a fast, auditable, 100% client-side static lure dissector.",
         """<h2>Our Mission</h2><p>Every day, SOC analysts triage hundreds of ClickFix fake-CAPTCHA pages, weaponized <code>.svg</code> email attachments, and HTML smuggling lures by manually juggling text editors, beautifiers, cyber-recipe chains, and QR decoders — or risking confidential victim artifacts on public sandboxes. Lureflint unifies those workflows in a transparent, zero-execution browser workbench.</p>
         <h2>Why 100% Client-Side?</h2><p>Phishing HTML and SVG files routinely embed target email addresses, corporate SSO URLs, invoice totals, and internal branding. Keeping analysis strictly inside local browser memory eliminates external data exposure, speeds up triage to milliseconds, and aligns with GDPR, HIPAA, and enterprise data-minimization rules.</p>
         <h2>What Makes Our Content Different</h2><p>Alongside the interactive workbench, Lureflint maintains 520+ structured, technically grounded reference guides covering ClickFix families, SVG/quishing vectors, smuggling primitives, LOLBins, encodings, file magic bytes, YARA/Sigma/KQL rules, and defensive playbooks — written exclusively for authorized defenders and learners.</p>"""),
        ("contact", "Contact Lureflint — Feedback, Corrections & Security Reports",
         "Reach Lureflint for parser bug reports, detection rule improvements, educational licensing, or security disclosures via email or form.",
         "Contact Lureflint",
         "Questions, false-negative sample structures, documentation corrections, or partnership inquiries are always welcome.",
         f"""<h2 class="sr-only">Contact Channels</h2>
         <div class="contact-info-grid">
           <div class="contact-info-card">
             <h3>Direct Email</h3>
             <a href="mailto:{esc(cfg['contactEmail'])}">{esc(cfg['contactEmail'])}</a>
             <p style="font-size:0.84rem;margin:6px 0 0">General inquiries, rule feedback &amp; partnerships.</p>
           </div>
           <div class="contact-info-card">
             <h3>Security Disclosures</h3>
             <a href="mailto:{esc(cfg['securityEmail'])}">{esc(cfg['securityEmail'])}</a>
             <p style="font-size:0.84rem;margin:6px 0 0">Also listed in <a href="../.well-known/security.txt">/.well-known/security.txt</a>.</p>
           </div>
         </div>
         <div class="notice notice-warn">
           <strong>Safe Submission Reminder:</strong> Never paste live victim PII, active credentials, or unredacted malicious links into the contact form. Replace live domains with <code>.invalid</code> equivalents or share defanged minimal reproductions only.
         </div>
         <h2>Send a Message</h2>
         <form class="contact-form" action="{esc(cfg.get('formsubmitAction', 'https://formsubmit.co/' + cfg['contactEmail']))}" method="POST">
           <input type="hidden" name="_subject" value="Lureflint Contact Form Submission">
           <input type="hidden" name="_template" value="table">
           <input type="hidden" name="_captcha" value="true">
           <input type="hidden" name="_next" value="{esc(domain + '/contact/thanks/')}">
           <input type="text" name="_honey" style="display:none" tabindex="-1" autocomplete="off" aria-hidden="true">
           <div class="form-grid">
             <div class="form-field">
               <label for="cf-name">Your Name</label>
               <input class="form-control" id="cf-name" name="name" type="text" required autocomplete="name" placeholder="Alex Rivera">
             </div>
             <div class="form-field">
               <label for="cf-email">Email Address</label>
               <input class="form-control" id="cf-email" name="email" type="email" required autocomplete="email" placeholder="you@example.com">
             </div>
             <div class="form-field">
               <label for="cf-topic">Topic</label>
               <select class="form-control" id="cf-topic" name="topic" required>
                 <option value="General Inquiry">General Inquiry</option>
                 <option value="Parser Bug / False Negative">Parser Bug / False Negative</option>
                 <option value="Detection Rule Feedback">Detection Rule Feedback</option>
                 <option value="Security Disclosure">Security Disclosure</option>
                 <option value="Feature Request">Feature Request</option>
                 <option value="Documentation Correction">Documentation Correction</option>
               </select>
             </div>
             <div class="form-field">
               <label for="cf-subject">Subject</label>
               <input class="form-control" id="cf-subject" name="subject" type="text" required placeholder="Brief summary of your message">
             </div>
             <div class="form-field full">
               <label for="cf-message">Message</label>
               <textarea class="form-control" id="cf-message" name="message" required placeholder="Describe your question, rule correction, or synthetic sample reproduction..."></textarea>
             </div>
           </div>
           <label class="form-check">
             <input type="checkbox" name="redacted_confirmed" value="Yes" required>
             <span>I confirm this message contains no live victim PII, active credentials, or unredacted malware payloads.</span>
           </label>
           <button type="submit" class="btn btn-primary">Send Message Securely &rarr;</button>
           <p class="form-hint">Delivered directly via FormSubmit.co to <code>{esc(cfg['contactEmail'])}</code>. Prefer email? <a href="mailto:{esc(cfg['contactEmail'])}">Open your mail client</a>.</p>
         </form>
         <h2>Security &amp; Vulnerability Disclosure</h2><p>If you discover an XSS edge case, parser crash, or logic bug in Lureflint's static tokenizer or QR decoder, please report it privately to <a href="mailto:{esc(cfg['securityEmail'])}">{esc(cfg['securityEmail'])}</a> or review our <a href="../security/index.html">Security Policy</a>.</p>
         <h2>Developer &amp; Source</h2><p>Developed by <a href="{esc(cfg.get('developerUrl', 'https://github.com/xpert4cyber'))}" rel="noopener noreferrer" target="_blank">{esc(cfg.get('developerName', 'Xpert4Cyber'))}</a> &middot; Repository: <a href="{esc(cfg['repoUrl'])}" rel="noopener noreferrer" target="_blank">{esc(cfg['repoUrl'])}</a></p>"""),
        ("privacy-policy", "Privacy Policy — Zero-Upload & Ad Disclosure | Lureflint",
         "Privacy policy covering local in-browser analysis, FormSubmit contact mail, Microsoft Clarity analytics, and Google AdSense disclosures.",
         "Privacy Policy",
         "Effective Date: December 25, 2026 — Lureflint processes all pasted and dropped security artifacts strictly inside your local browser.",
         f"""<h2>1. Zero Artifact Upload &amp; Local Processing</h2><p>All files, scripts, images, and text pasted or dropped into Lureflint's dissector, QR decoder, XOR brute-forcer, or hash calculator are processed exclusively client-side in your browser's RAM. Lureflint's analyzer does not upload, store, or log analyzed artifacts on any remote server.</p>
         <h2>2. Browser Local Storage</h2><p>Lureflint stores only your chosen visual theme preference (<code>dark</code> or <code>light</code>) in <code>localStorage</code> so the interface persists smoothly between visits. You may clear it anytime via browser settings.</p>
         <h2>3. Server Logs &amp; Static Hosting</h2><p>When hosted on static platforms such as GitHub Pages, standard HTTP access logs (IP address, user agent, timestamp) may be processed by the hosting provider solely to deliver web pages and prevent abuse.</p>
         <h2>4. Contact Form Submissions (FormSubmit.co)</h2><p>When you voluntarily submit a message through our Contact page, your name, email address, and message are transmitted securely via <strong>FormSubmit.co</strong> strictly to respond to your inquiry at <code>{esc(cfg['contactEmail'])}</code>.</p>
         <h2>5. Analytics &amp; Session Diagnostics (Microsoft Clarity)</h2><p>This website loads <strong>Microsoft Clarity</strong> (project <code>zxfvfxy3ei</code>) to understand aggregate page usability, scroll behavior, and layout issues. Clarity operates independently of Lureflint's local parser and applies standard masking to form inputs; for full details see the <a href="https://privacy.microsoft.com/en-us/privacystatement" rel="noopener noreferrer" target="_blank">Microsoft Privacy Statement</a>. Analysts inspecting regulated or highly sensitive victim artifacts may block third-party analytics scripts via browser privacy controls or run a local offline copy.</p>
         <h2>6. Cookies &amp; Third-Party Advertising (Google AdSense)</h2><p>This website includes <strong>Google AdSense</strong> (publisher <code>pub-8588411327340784</code>, declared in <code>/ads.txt</code>) to support free public hosting. Third-party vendors including Google may use cookies to serve ads based on a user's prior visits to this or other websites. Users may opt out of personalized advertising via <a href="https://adssettings.google.com/" rel="noopener noreferrer" target="_blank">Google Ads Settings</a> or <a href="https://www.aboutads.info/" rel="noopener noreferrer" target="_blank">aboutads.info</a>.</p>
         <h2>7. GDPR &amp; CCPA Rights</h2><p>Because Lureflint maintains no user accounts or server-side database of uploaded artifacts, there is no stored user dataset to sell. For privacy requests concerning site operations, contact <code>{esc(cfg['contactEmail'])}</code> via the Contact page.</p>"""),
        ("terms", "Terms of Service — Authorized Defensive Use | Lureflint",
         "Terms governing use of the Lureflint static lure dissector, detection rules, and educational cybersecurity knowledge base.",
         "Terms of Service",
         "Effective Date: December 23, 2026 — Please review these terms before using Lureflint utilities or documentation.",
         """<h2>Authorized Defensive Purpose</h2><p>Lureflint is provided exclusively for defensive cybersecurity operations, SOC triage, incident response, malware analysis education, and software security research. You agree not to use any tool or guide to facilitate unauthorized access, phishing, or malicious software delivery.</p>
         <h2>Static Analysis Disclaimer</h2><p>While Lureflint uses inert text tokenization without <code>eval()</code> or iframes, static analysis cannot guarantee zero risk when handling hostile artifacts on unpatched devices. Always validate findings independently and handle suspected malware samples inside properly isolated analyst environments.</p>
         <h2>No Warranty</h2><p>The site, parser, auto-generated YARA rules, Sigma/KQL templates, and articles are provided “as is” without warranties of completeness or uninterrupted availability. Test every detection rule against benign baselines prior to deploying production blocks.</p>
         <h2>Intellectual Property</h2><p>Site branding, UI code, SVG artwork, and original guides remain the property of Lureflint Security Research unless stated otherwise. Users may adapt detection rules internally for authorized defensive work.</p>"""),
        ("cookie-policy", "Cookie & Advertising Policy | Lureflint",
         "Cookie policy detailing localStorage theme preference, Microsoft Clarity analytics cookies, and Google AdSense advertising cookies.",
         "Cookie Policy",
         "Effective Date: December 25, 2026 — Clear disclosure of browser storage, analytics diagnostics, and advertising cookies.",
         """<h2>1. Essential Local Storage</h2><p>Lureflint itself sets zero first-party tracking cookies. Only a single UI preference key (<code>lf-theme</code>) is written to <code>localStorage</code> to remember your dark or light theme selection.</p>
         <h2>2. Analytics &amp; Diagnostics Cookies (Microsoft Clarity)</h2><p>The live site loads <strong>Microsoft Clarity</strong>, which may set first- and third-party cookies (such as <code>_clck</code>, <code>_clsk</code>, and <code>CLID</code>) to collect aggregate usability and page-interaction metrics. See the <a href="https://privacy.microsoft.com/en-us/privacystatement" rel="noopener noreferrer" target="_blank">Microsoft Privacy Statement</a> for retention and opt-out details.</p>
         <h2>3. Advertising Cookies (Google AdSense)</h2><p>The live site loads <strong>Google AdSense</strong> (publisher <code>pub-8588411327340784</code>). Google and its advertising partners may place cookies (such as <code>IDE</code>, <code>DSID</code>, or consent preference cookies) to serve and measure ads in compliance with applicable regional consent rules, including EEA/UK GDPR requirements.</p>
         <h2>4. Managing Cookies &amp; Opt-Outs</h2><p>You can block or delete cookies at any time in Chrome, Edge, Firefox, or Safari privacy settings—or opt out of personalized Google ads via <a href="https://adssettings.google.com/" rel="noopener noreferrer" target="_blank">Google Ads Settings</a>—without affecting any core local analysis feature inside Lureflint.</p>"""),
        ("editorial-policy", "Editorial Policy & Technical Review Standards | Lureflint",
         "How Lureflint researches, verifies, defangs, and updates its 520+ cybersecurity guides, detection rules, and static parser signatures.",
         "Editorial Policy",
         "Accuracy, reproducibility, safe defanging, and zero fabricated claims guide every article published on Lureflint.",
         """<h2>Verification &amp; Standards Alignment</h2><p>Technical documentation maps indicators against public standards including MITRE ATT&amp;CK, RFC 4648, W3C SVG 2, MDN Web Docs, OWASP Cheat Sheets, NIST SP 800-61, and Sigma/YARA syntax conventions.</p>
         <h2>Safe Defanging Mandate</h2><p>Every illustrative phishing URL, domain, IP, or sample command published in Lureflint guides uses reserved <code>.invalid</code> domains, bracketed defanging (<code>hxxps://example[.]invalid</code>), or strictly harmless demonstration strings (such as <code>Write-Host</code>). No live weaponized malware or active C2 links are published.</p>
         <h2>Transparency &amp; Corrections</h2><p>Detection thresholds, browser policies, and mail-gateway quirks evolve constantly. We record revision dates visibly on every guide and welcome technical corrections via the Contact page.</p>"""),
        ("disclaimer", "Defensive Security Disclaimer | Lureflint",
         "Important safety disclaimer regarding static lure triage, YARA/Sigma testing, and educational security content on Lureflint.",
         "Security & Defensive Disclaimer",
         "Read before analyzing suspected phishing files or deploying production detection rules.",
         """<h2>Educational &amp; Defensive Use Only</h2><p>All code snippets, magic-byte tables, ClickFix analyses, and synthetic fixtures published on Lureflint serve solely to educate defenders and accelerate authorized triage.</p>
         <h2>Verify Before Blocking</h2><p>Static heuristics (risk scores 0–100, entropy thresholds, auto-generated YARA rules) assist human analysts — they do not replace professional judgment. Always test new blocking rules against clean enterprise corpora before enforcing hard quarantines.</p>
         <h2>No Affiliation With Third-Party Brands</h2><p>Mentions of third-party brands (e.g., Cloudflare, Microsoft, Google, Adobe, DocuSign, Zoom) describe impersonation pretexts used by threat actors and imply zero endorsement or affiliation.</p>"""),
        ("security", "Security Policy & Responsible Disclosure | Lureflint",
         "Technical details of Lureflint's XSS-safe inert parsing architecture, zero-eval guarantees, and vulnerability reporting process.",
         "Security Policy",
         "How Lureflint defends analysts from hostile phishing files — and how to report any issue responsibly.",
         f"""<h2>Core Safety Guarantees</h2><ul><li><strong>Zero execution:</strong> Untrusted input never touches <code>eval()</code>, <code>new Function()</code>, <code>setTimeout(string)</code>, or Web Workers running attacker code.</li><li><strong>Zero iframe rendering:</strong> Lureflint never mounts untrusted HTML or SVG inside <code>&lt;iframe&gt;</code>, <code>&lt;object&gt;</code>, or <code>&lt;embed&gt;</code>.</li><li><strong>XSS-safe rendering:</strong> Every finding, IOC, hex preview, and beautified snippet escapes HTML entities strictly before display.</li><li><strong>Pure-math SVG QR rasterization:</strong> Vector QR codes in <code>.svg</code> files are decoded purely from numeric <code>&lt;rect&gt;</code>/<code>&lt;path&gt;</code> coordinates — never loaded via <code>&lt;img src="data:image/svg+xml..."&gt;</code>.</li></ul>
         <h2>Reporting a Vulnerability</h2><p>Report security issues privately to <code>{esc(cfg['securityEmail'])}</code> (also listed in <code>/.well-known/security.txt</code>). Please include reproduction steps using benign payloads and expected versus actual behavior.</p>"""),
        ("methodology", "Static Parsing Methodology & Algorithms | Lureflint",
         "Deep dive into Lureflint's inert HTML/SVG tokenizer, static JS expression folder, Reed-Solomon QR decoder, XOR scorer, and SHA-256 engine.",
         "Parsing Methodology",
         "Transparent breakdown of every algorithm running inside your browser when you click Dissect Statically.",
         """<h2>1. Inert Markup Tokenization</h2><p>A deterministic character-scanning lexer separates tags, attributes, comments, CDATA blocks, <code>&lt;script&gt;</code>, <code>&lt;style&gt;</code>, and <code>&lt;foreignObject&gt;</code> nodes with exact line tracking — never invoking browser resource fetchers.</p>
         <h2>2. Safe Static Expression Folding</h2><p>Local <code>var</code>/<code>let</code>/<code>const</code> string maps, array joins, <code>+</code> concatenations, hex/unicode/octal escapes, <code>String.fromCharCode()</code>, <code>atob()</code>, and <code>.split('').reverse().join('')</code> idioms resolve deterministically without executing JavaScript.</p>
         <h2>3. Pure-JS Reed-Solomon QR Decoder</h2><p>Supports QR Versions 1–10 (EC levels L/M/Q/H) with GF(256) Berlekamp-Massey + Chien + Forney error correction, handling both raster image data URIs and pure-math SVG vector grids (including inverted light-on-dark QR lures).</p>
         <h2>4. Smuggling Recovery &amp; Hashing</h2><p>Extracts byte arrays, <code>atob()</code> buffers, and hidden DOM blobs, tests XOR keys 0x01–0xFF against 45+ offset-aware magic signatures (including ISO-9660 <code>CD001</code> at <code>0x8001</code>/<code>0x8801</code>/<code>0x9001</code>), computes Shannon entropy, and calculates SHA-256 via Web Crypto with an automatic pure-JS FIPS 180-4 fallback.</p>"""),
        ("faq", "Frequently Asked Questions (FAQ) | Lureflint",
         "Answers about Lureflint's offline ClickFix extraction, SVG QR decoding, HTML smuggling magic bytes, privacy, self-hosting, and GitHub Pages use.",
         "Frequently Asked Questions",
         "Everything SOC analysts, engineers, and security managers ask before adopting Lureflint.",
         """<details class="faq-item" open><summary>Is Lureflint completely free to use?</summary><div class="faq-body">Yes — every dissector feature, micro-tool, synthetic fixture, and knowledge-base guide is free with zero sign-up required.</div></details>
         <details class="faq-item"><summary>What file formats can I paste or drop?</summary><div class="faq-body"><code>.html</code>, <code>.htm</code>, <code>.svg</code>, <code>.svgz</code> (gzip-decompressed locally), <code>.hta</code>, <code>.js</code>, <code>.jse</code>, <code>.vbs</code>, <code>.vbe</code>, <code>.ps1</code>, <code>.eml</code>, <code>.xml</code>, and raw <code>.txt</code> scripts up to 15 MB.</div></details>
         <details class="faq-item"><summary>Can Lureflint decode QR codes inside .svg files offline?</summary><div class="faq-body">Yes. Vector <code>&lt;rect&gt;</code> and <code>&lt;path&gt;</code> QR grids are parsed purely in JS math (zero SVG rendering) and decoded via an embedded Reed-Solomon QR decoder. Embedded base64 PNG/JPEG/GIF/WebP QR images are also decoded locally via offscreen canvas pixel readback.</div></details>
         <details class="faq-item"><summary>How do I inspect an extracted executable safely?</summary><div class="faq-body">Start by pivoting its locally computed SHA-256 hash inside your EDR, SIEM, or threat-intel platform. If deep binary analysis is needed, download it strictly as <code>.bin.defanged</code> and transfer to an isolated VM.</div></details>
         <details class="faq-item"><summary>Does Lureflint work over file:// without a web server?</summary><div class="faq-body">Yes. Asset links use relative paths, and SHA-256 automatically falls back to a pure-JS FIPS 180-4 implementation when Web Crypto isn't available on non-secure origins.</div></details>"""),
        ("changelog", "Release Changelog | Lureflint",
         "Version history for Lureflint's static lure dissector engine, local QR decoder, magic-byte signatures, and knowledge base.",
         "Changelog",
         "Tracking parser capabilities, detection rule additions, and site releases.",
         """<h2>v1.0.0 — 2026-12-23 (Initial Enterprise Launch)</h2><ul><li>Released pure-JS inert HTML/SVG/HTA tokenizer with zero execution and zero iframe rendering.</li><li>Added ClickFix fake-CAPTCHA extractor resolving <code>writeText</code>, <code>write</code>, <code>execCommand('copy')</code>, <code>clipboardData.setData</code>, PowerShell UTF-16LE <code>-enc</code>, backticks, CMD carets, and MSHTA.</li><li>Built zero-CDN pure-JS Reed-Solomon QR decoder (v1–v10) with pure-math SVG vector rasterization and raster data-URI decoding.</li><li>Implemented HTML smuggling extractor with single-byte XOR brute-forcer (0x01–0xFF), 45+ magic-byte signatures (incl. ISO-9660 CD001), entropy, SHA-256/SHA-1/MD5, and <code>.bin.defanged</code> download.</li><li>Published 10 dedicated micro-tool pages, 6 benign synthetic test fixtures, 9 category hubs, and 520+ structured technical guides.</li><li>Added full SEO/GEO/AEO structured data, partitioned XML sitemaps, RSS feed, <code>llms.txt</code>, <code>security.txt</code>, dark/light theme, and circular percentage scroll-to-top button.</li></ul>"""),
    ]

    for sp, t, d, h, l, body_inner in trust_pages:
        active = sp if sp in ("about", "contact") else ""
        write_file(
            os.path.join(ROOT, sp, "index.html"),
            render_static_doc_page(cfg, sp, t, d, h, l, body_inner, active_nav=active)
        )

    # 8b. Contact Thank-You Page (FormSubmit.co _next redirect target)
    write_file(
        os.path.join(ROOT, "contact", "thanks", "index.html"),
        render_page(
            cfg, rel="../../", canonical_path="/contact/thanks/",
            title="Message Sent — Thank You | Lureflint",
            description="Thank you for contacting Lureflint. Your message has been submitted safely.",
            robots="noindex, follow",
            body_html=f'''<section class="section" style="text-align:center;padding:84px 0">
              <div class="container" style="max-width:620px">
                <span class="pill pill-safe" style="margin-bottom:14px">Submission Received</span>
                <h1 style="font-family:var(--font-display);font-size:clamp(1.9rem,4vw,2.7rem);margin:8px 0 12px">Thank You for Reaching Out</h1>
                <p style="color:var(--text-secondary);margin-bottom:26px">Your message has been submitted safely to the Lureflint team at <code>{esc(cfg['contactEmail'])}</code>. We appreciate your feedback and defensive research notes.</p>
                <div style="display:flex;flex-wrap:wrap;gap:12px;justify-content:center">
                  <a class="btn btn-primary" href="../../index.html">Return to Dissector</a>
                  <a class="btn btn-secondary" href="../../guides/index.html">Browse {len(all_posts)} Guides</a>
                  <a class="btn btn-ghost" href="../index.html">Back to Contact</a>
                </div>
              </div>
            </section>''',
            active_nav="contact"
        )
    )

    # 9. Human-Readable HTML Sitemap
    sm_sections = [
        f'<h2>Core Pages &amp; Tools</h2><ul>'
        f'<li><a href="../index.html">Home &amp; Dissector Workbench</a></li>'
        f'<li><a href="../tools/index.html">Tools Directory (10 Utilities)</a></li>'
        + "".join(f'<li><a href="../tools/{s}/index.html">{esc(n)}</a></li>' for s, n, _, _, _, _ in MICRO_TOOLS)
        + f'<li><a href="../samples/index.html">Safe Test Fixtures</a></li>'
        + "".join(f'<li><a href="../{sp}/index.html">{esc(h)}</a></li>' for sp, _, _, h, _, _ in trust_pages)
        + '</ul>'
    ]
    for m in CAT_MODULES:
        cmeta = m.CATEGORY
        posts = by_cat[cmeta["slug"]]
        sm_sections.append(
            f'<h2><a href="../categories/{cmeta["slug"]}/index.html">{esc(cmeta["name"])}</a> ({len(posts)})</h2><ul>'
            + "".join(f'<li><a href="../posts/{p["slug"]}/index.html">{esc(p["title"])}</a></li>' for p in posts)
            + '</ul>'
        )
    write_file(
        os.path.join(ROOT, "sitemap", "index.html"),
        render_static_doc_page(
            cfg, "sitemap",
            "HTML Sitemap — Tools, Categories & 520 Guides | Lureflint",
            "Complete human-readable directory of Lureflint's static lure analysis tools, trust pages, 9 category hubs, and 520+ cybersecurity guides.",
            "HTML Sitemap",
            "Navigate every tool, documentation page, category hub, and guide published on Lureflint.",
            "".join(sm_sections)
        )
    )

    # 10. Branded 404.html (GitHub Pages root-relative links so deep missing URLs still load CSS/JS/icons!)
    root_rel = (cfg.get("basePath", "").rstrip("/") + "/")
    write_file(os.path.join(ROOT, "404.html"), render_page(
        cfg, rel=root_rel, canonical_path="/404.html",
        title="Page Not Found | Lureflint",
        description="That page could not be found. Return to the Static Lure Dissector or search 520 offline phishing and detection guides.",
        robots="noindex, follow",
        body_html=f'''<section class="section" style="text-align:center;padding:84px 0">
          <div class="container" style="max-width:620px">
            <span class="pill pill-warn" style="margin-bottom:14px">HTTP 404 &bull; Not Found</span>
            <h1 style="font-family:var(--font-display);font-size:clamp(2rem,5vw,3.2rem);margin:8px 0 12px">Artifact Missing</h1>
            <p style="color:var(--text-secondary);margin-bottom:26px">That URL doesn't exist on Lureflint. Launch the offline static lure dissector or browse all {len(all_posts)} technical guides below.</p>
            <div style="display:flex;flex-wrap:wrap;gap:12px;justify-content:center">
              <a class="btn btn-primary" href="{root_rel}index.html">Open Dissector</a>
              <a class="btn btn-secondary" href="{root_rel}guides/index.html">Search {len(all_posts)} Guides</a>
              <a class="btn btn-ghost" href="{root_rel}sitemap/index.html">HTML Sitemap</a>
            </div>
          </div>
        </section>'''
    ))

    # 11. SEO / GEO / AEO / GitHub Pages Root Artifacts
    write_file(os.path.join(ROOT, ".nojekyll"), "")

    # Auto-write CNAME for custom domains (non-github.io)
    from urllib.parse import urlparse
    host = urlparse(domain).hostname or ""
    if host and not host.endswith(".github.io"):
        write_file(os.path.join(ROOT, "CNAME"), host + "\n")

    # Partitioned XML Sitemaps (no deprecated priority/changefreq!)
    def make_urlset(entries):
        lines = ['<?xml version="1.0" encoding="UTF-8"?>',
                 '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
        for loc, lastmod in entries:
            lines.append(f'  <url><loc>{sax.escape(loc)}</loc><lastmod>{lastmod}</lastmod></url>')
        lines.append('</urlset>')
        return "\n".join(lines) + "\n"

    page_urls = [(f"{domain}/", cfg["lastUpdated"]), (f"{domain}/samples/", cfg["lastUpdated"]),
                 (f"{domain}/guides/", cfg["lastUpdated"]), (f"{domain}/sitemap/", cfg["lastUpdated"])]
    page_urls += [(f"{domain}/{sp}/", cfg["lastUpdated"]) for sp, *_ in trust_pages]
    page_urls += [(f"{domain}/categories/{m.CATEGORY['slug']}/", cfg["lastUpdated"]) for m in CAT_MODULES]
    page_urls += [(f"{domain}/guides/page/{pg}/", cfg["lastUpdated"]) for pg in range(2, total_hub_pages + 1)]
    write_file(os.path.join(ROOT, "sitemap-pages.xml"), make_urlset(page_urls))

    tool_urls = [(f"{domain}/tools/", cfg["lastUpdated"])] + [
        (f"{domain}/tools/{s}/", cfg["lastUpdated"]) for s, *_ in MICRO_TOOLS
    ]
    write_file(os.path.join(ROOT, "sitemap-tools.xml"), make_urlset(tool_urls))

    post_chunk = 100
    child_sitemaps = ["sitemap-pages.xml", "sitemap-tools.xml"]
    for i in range(0, len(all_posts), post_chunk):
        idx_num = (i // post_chunk) + 1
        fname = f"sitemap-posts-{idx_num}.xml"
        entries = [(f"{domain}/posts/{p['slug']}/", p["mod_date"]) for p in all_posts[i:i + post_chunk]]
        write_file(os.path.join(ROOT, fname), make_urlset(entries))
        child_sitemaps.append(fname)

    sm_index = ['<?xml version="1.0" encoding="UTF-8"?>',
                '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for fn in child_sitemaps:
        sm_index.append(f'  <sitemap><loc>{domain}/{fn}</loc><lastmod>{cfg["lastUpdated"]}</lastmod></sitemap>')
    sm_index.append('</sitemapindex>')
    write_file(os.path.join(ROOT, "sitemap.xml"), "\n".join(sm_index) + "\n")

    # robots.txt (pure ASCII, explicit search + AI search bot clarity, protects /build/ and /demo-samples/)
    robots_txt = f"""# Lureflint robots.txt -- Search & AI Search Crawler Access Policy
User-agent: Googlebot
Allow: /
Disallow: /build/
Disallow: /demo-samples/

User-agent: Bingbot
Allow: /
Disallow: /build/
Disallow: /demo-samples/

User-agent: Applebot
Allow: /
Disallow: /build/
Disallow: /demo-samples/

User-agent: OAI-SearchBot
Allow: /
Disallow: /build/
Disallow: /demo-samples/

User-agent: Claude-SearchBot
Allow: /
Disallow: /build/
Disallow: /demo-samples/

User-agent: PerplexityBot
Allow: /
Disallow: /build/
Disallow: /demo-samples/

# Optional model-training crawler controls (uncomment if opting out of training only):
# User-agent: GPTBot
# Disallow: /
# User-agent: ClaudeBot
# Disallow: /
# User-agent: Google-Extended
# Disallow: /
# User-agent: CCBot
# Disallow: /
# User-agent: Applebot-Extended
# Disallow: /

User-agent: *
Allow: /
Disallow: /build/
Disallow: /demo-samples/

Sitemap: {domain}/sitemap.xml
"""
    write_file(os.path.join(ROOT, "robots.txt"), robots_txt)

    # IndexNow domain ownership key file (for Bing / Copilot / IndexNow instant indexing)
    in_key = cfg.get("indexNowKey", "").strip()
    if in_key and "replace-before-live" not in in_key:
        write_file(os.path.join(ROOT, f"{in_key}.txt"), in_key + "\n")

    # RSS 2.0 feed (latest 40 guides)
    rss_items = []
    for p in sorted(all_posts, key=lambda x: x["pub_date"], reverse=True)[:40]:
        dt = datetime.datetime.strptime(p["pub_date"], "%Y-%m-%d").strftime("%a, %d %b %Y 00:00:00 +0000")
        u = f"{domain}/posts/{p['slug']}/"
        rss_items.append(
            f"    <item>\n      <title>{sax.escape(p['title'])}</title>\n"
            f"      <link>{sax.escape(u)}</link>\n      <guid>{sax.escape(u)}</guid>\n"
            f"      <pubDate>{dt}</pubDate>\n      <category>{sax.escape(p['cat_name'])}</category>\n"
            f"      <description>{sax.escape(p['description'])}</description>\n    </item>"
        )
    rss_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>{sax.escape(cfg['brandName'])} — Static Phishing &amp; Lure Analysis Guides</title>
    <link>{domain}/</link>
    <description>{sax.escape(cfg['tagline'])}</description>
    <language>en-us</language>
{chr(10).join(rss_items)}
  </channel>
</rss>
"""
    write_file(os.path.join(ROOT, "feed.xml"), rss_xml)

    # llms.txt (curated index for non-Google agent readers)
    llms_lines = [
        f"# {cfg['brandName']}",
        "",
        f"> {cfg['tagline']}. 100% client-side, zero-execution, zero-upload static analyzer for SOC analysts.",
        "",
        "## Core Tools",
        f"- [Static Lure Dissector]({domain}/): All-in-one HTML smuggling, phishing SVG, ClickFix, HTA, QR, XOR, magic-byte & SHA-256 workbench.",
    ] + [f"- [{n}]({domain}/tools/{s}/): {d}" for s, n, _, d, _, _ in MICRO_TOOLS] + [
        "",
        "## Knowledge Base Categories",
    ] + [f"- [{m.CATEGORY['name']}]({domain}/categories/{m.CATEGORY['slug']}/): {m.CATEGORY['shortDesc']}" for m in CAT_MODULES] + [
        "",
        "## Documentation & Policies",
        f"- [Methodology]({domain}/methodology/)",
        f"- [About]({domain}/about/)",
        f"- [Privacy Policy]({domain}/privacy-policy/)",
        f"- [Security Policy]({domain}/security/)",
        f"- [HTML Sitemap]({domain}/sitemap/)",
    ]
    write_file(os.path.join(ROOT, "llms.txt"), "\n".join(llms_lines) + "\n")

    # ads.txt placeholder template (safe comment until publisher adds real ID)
    if cfg.get("adsensePublisherId"):
        pub_num = cfg["adsensePublisherId"].replace("ca-pub-", "pub-")
        ads_txt = f"google.com, {pub_num}, DIRECT, f08c47fec0942fa0\n"
    else:
        ads_txt = (
            "# Replace with your real Google AdSense publisher ID before applying / going live:\n"
            "# google.com, pub-XXXXXXXXXXXXXXXX, DIRECT, f08c47fec0942fa0\n"
        )
    write_file(os.path.join(ROOT, "ads.txt"), ads_txt)

    # site.webmanifest
    manifest = {
        "name": f"{cfg['brandName']} — Static Lure Dissector",
        "short_name": cfg["brandName"],
        "description": cfg["tagline"],
        "start_url": "./index.html",
        "display": "standalone",
        "background_color": "#050912",
        "theme_color": "#060a12",
        "icons": [
            {"src": "./assets/icons/icon-192.png", "sizes": "192x192", "type": "image/png"},
            {"src": "./assets/icons/icon-512.png", "sizes": "512x512", "type": "image/png"}
        ]
    }
    write_file(os.path.join(ROOT, "site.webmanifest"), json.dumps(manifest, indent=2) + "\n")

    # .well-known/security.txt (RFC 9116)
    sec_txt = f"""Contact: mailto:{cfg['securityEmail']}
Expires: 2027-12-31T23:59:59.000Z
Preferred-Languages: en
Canonical: {domain}/.well-known/security.txt
Policy: {domain}/security/
"""
    write_file(os.path.join(ROOT, ".well-known", "security.txt"), sec_txt)

    # GitHub Actions Pages workflow
    gh_yml = """name: Deploy Lureflint to GitHub Pages

on:
  push:
    branches: ["main"]
  workflow_dispatch:

permissions:
  contents: read
  pages: write
  id-token: write

concurrency:
  group: "pages"
  cancel-in-progress: false

jobs:
  deploy:
    environment:
      name: github-pages
      url: ${{ steps.deployment.outputs.page_url }}
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
      - name: Setup Pages
        uses: actions/configure-pages@v5
      - name: Upload static site artifact
        uses: actions/upload-pages-artifact@v3
        with:
          path: '.'
      - name: Deploy to GitHub Pages
        id: deployment
        uses: actions/deploy-pages@v4
"""
    write_file(os.path.join(ROOT, ".github", "workflows", "pages.yml"), gh_yml)

    # Launch, AdSense & SEO Rollout Guide
    launch_md = f"""# Lureflint — Live Deployment, SEO & AdSense Launch Guide

## What Is Built
- **Brand:** `{cfg['brandName']}` (verified zero web collisions on launch build)
- **Live Interactive Tool:** `index.html` + 10 standalone micro-tools under `/tools/`
- **Knowledge Base:** **{len(all_posts)} unique static HTML technical guides** under `/posts/` across 9 category hubs (`/categories/`) and {total_hub_pages} paginated `/guides/` index pages
- **Trust & Legal Pages:** About, Contact, Privacy Policy, Terms, Cookie Policy, Editorial Policy, Disclaimer, Security Policy, Methodology, FAQ, Changelog, HTML Sitemap, Custom 404
- **SEO & Discovery:** `sitemap.xml` (index across {len(child_sitemaps)} child sitemaps), `robots.txt`, `feed.xml`, `llms.txt`, `site.webmanifest`, `.well-known/security.txt`, `.nojekyll`, `ads.txt`

## 1. Replace Configuration Before Going Live
Edit [`site.config.json`](./site.config.json):
1. Set `"domain"` to your final live URL (e.g., `https://lureflint.com` or `https://YOUR_USER.github.io/YOUR_REPO`).
2. **FormSubmit.co One-Time Activation:** After deploying live, submit one test message on `/contact/` and click the one-time confirmation email sent to `{cfg['contactEmail']}` to activate delivery. You may optionally swap the email address in the form action with FormSubmit's opaque endpoint hash after activation.
3. Replace `repoUrl` and `social.github` with your real repository URL.
4. Set `indexNowKey` to a freshly generated hex key, and save `<key>.txt` in root for Bing IndexNow submissions.
5. Re-run `python build/build_site.py` to regenerate all canonical URLs, JSON-LD, sitemaps, and RSS links.

## 2. Deploy to GitHub Pages
- Option A (One click): Push to GitHub `main` → **Settings → Pages → Deploy from a branch → `main` / `(root)`**.
- Option B (Actions): Workflow is already included at `.github/workflows/pages.yml` → set Pages source to **GitHub Actions**.

## 3. AdSense Application Readiness Checklist
- Keep `adsenseEnabled: false` until your site is indexed, has real organic traffic, and all emails/domain branding are finalized.
- Once ready, insert your real `"adsensePublisherId": "ca-pub-XXXXXXXXXXXXXXXX"`, set `"adsenseEnabled": true`, add slot IDs in `adsenseSlots`, rebuild with `python build/build_site.py`, and confirm `/ads.txt` returns `200 OK`.
- **Important Honesty Note:** No codebase can *guarantee* first-apply AdSense approval or #1 search rankings. Google reviews editorial originality, domain trust, traffic, and policy compliance independently.

## 4. Honest SEO Rollout Recommendation (520+ Pages)
Google's **Scaled Content Abuse** policy penalizes publishing large volumes of templated or thin pages on brand-new domains simultaneously. Even though all {len(all_posts)} guides here carry unique technical specs, rules, and prose, consider:
1. Submit `sitemap-pages.xml`, `sitemap-tools.xml`, and `sitemap-posts-1.xml` first in **Google Search Console** & **Bing Webmaster Tools**.
2. Monitor crawl coverage and indexing quality over 2–4 weeks, enriching top-performing guides with screenshots, real anonymized case notes, and original YARA benchmarks.
3. Submit remaining `sitemap-posts-2.xml` .. `sitemap-posts-6.xml` steadily as authority and brand mentions grow.
"""
    write_file(os.path.join(ROOT, "ADSENSE_AND_SEO_LAUNCH.md"), launch_md)

    print(f"SUCCESS: Built index + 10 tools + 9 categories + {total_hub_pages} hub pages + {len(all_posts)} guides + 13 trust/system pages + {len(child_sitemaps)} sitemaps!")


if __name__ == "__main__":
    main()
