<div align="center">

![Lureflint — Static HTML Smuggling, Phishing .svg & ClickFix Lure Dissector](./assets/svg/readme-banner.svg)

<h1>Lureflint — HTML Smuggling, Phishing .svg &amp; ClickFix Static Lure Dissector</h1>

<p>
  <strong>100% client-side, zero-execution, zero-upload phishing artifact analysis for Tier-1/Tier-2 SOC analysts, DFIR responders, and detection engineers.</strong>
</p>

<p>
  <a href="https://www.lureflint.com/"><img src="https://img.shields.io/badge/Live%20Tool-www.lureflint.com-22d3ee?style=for-the-badge&amp;labelColor=0b1326" alt="Open Lureflint at www.lureflint.com"></a>
  <a href="https://www.lureflint.com/guides/"><img src="https://img.shields.io/badge/Knowledge%20Base-520%20Guides-10b981?style=for-the-badge&amp;labelColor=0b1326" alt="520 Security Guides"></a>
  <a href="https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G"><img src="https://img.shields.io/badge/Donate-PayPal-f59e0b?style=for-the-badge&amp;labelColor=0b1326" alt="Donate via PayPal"></a>
  <a href="https://github.com/xpert4cyber"><img src="https://img.shields.io/badge/Developed%20by-Xpert4Cyber-818cf8?style=for-the-badge&amp;labelColor=0b1326" alt="Developed by Xpert4Cyber"></a>
</p>

</div>

---

## What Is Lureflint?

**Lureflint** is a free, browser-based **static phishing lure dissector** built for GitHub Pages and offline SOC workstations. It parses pasted or dropped `.html`, `.htm`, `.svg`, `.svgz`, `.hta`, `.js`, `.vbs`, `.ps1`, and `.eml` files strictly as inert text—never executing scripts, mounting `<iframe>` tags, or uploading victim artifacts—and automatically extracts **ClickFix clipboard payloads**, **weaponized SVG elements and local QR codes**, and **smuggled Blob/XOR payloads with magic-byte detection and SHA-256 hashing**.

![Lureflint Verified Site and Engine Metrics](./assets/svg/readme-metrics.svg)

---

## Why Analysts Use Lureflint Daily

ClickFix fake-CAPTCHA clipboard-hijack pages, weaponized `.svg` attachments, and HTML smuggling (`Blob`/`Uint8Array`) lures represent one of the highest-volume daily Tier-1 and Tier-2 SOC ticket categories. Instead of chaining **Notepad++**, **jsbeautifier.org**, **CyberChef**, and third-party QR decoders—or leaking victim PII, internal URLs, and SSO tokens to public sandboxes—Lureflint performs the entire triage workflow inside local browser RAM in milliseconds.

![Lureflint Five-Stage Zero-Execution Static Analysis Pipeline](./assets/svg/readme-pipeline.svg)

### Comparison Against Manual Triage Workflows

| Capability | Manual Chain (Notepad++ + jsbeautifier + CyberChef + QR) | Public Sandboxes | **Lureflint (Offline Static)** |
|---|---|---|---|
| **Zero Artifact Upload / Victim PII Safe** | Partial (depends on web tools used) | No (publicly indexed risk) | **Yes — 0 bytes transmitted** |
| **Never Executes / Never `<iframe>`-Renders** | Manual care required | Runs live payload | **Yes — pure inert tokenizer** |
| **ClickFix `clipboard.writeText` / `execCommand('copy')` + PS/MSHTA** | Manual regex + UTF-16LE recipe | May stall on UA/click gates | **Automatic + layered decode** |
| **SVG `<script>`, `<foreignObject>`, `onload=`, `data:text/html;base64`** | Manual XML reading | Risk of beacon/redirect | **Automatic recursive extract** |
| **Local QR Decoding (Vector SVG + Raster Data URIs)** | Separate tool/phone scan | Varies | **Built-in pure-JS Reed-Solomon** |
| **HTML Smuggling `Blob`/`Uint8Array`/`atob`/XOR + Magic Bytes** | 5–8 manual CyberChef ops | Misses delayed drops | **Auto XOR `0x01–0xFF` + 45+ sigs** |
| **SHA-256 / SHA-1 / MD5 + YARA + Defanged IOC Export** | Multiple scripts | Requires upload | **One-click offline export** |

---

## Core Capabilities

### 1. ClickFix & Fake-CAPTCHA Extractor (`T1204.004`)
- Detects `navigator.clipboard.writeText`, `navigator.clipboard.write` (`ClipboardItem`), `document.execCommand('copy')`, and `clipboardData.setData` hijack handlers.
- Statically folds JS variable string maps, `+` concatenations, hex/unicode/octal escapes, `String.fromCharCode()`, `atob()`, and `.split('').reverse().join('')` **without `eval()`**.
- Automatically unwraps **PowerShell UTF-16LE `-EncodedCommand` (`-enc`)**, backtick obfuscation, CMD caret (`^`) escapes, `FromBase64String`, `mshta`, `rundll32`, `regsvr32`, `certutil`, `curl`, `bash`, and `osascript` stages.
- Flags social-engineering cues (Cloudflare Turnstile spoofs, fake reCAPTCHA modals, `Win+R`, `Ctrl+V`, `Press Enter`, Ray-ID pressure pretexts).

### 2. Weaponized `.svg` & Quishing Analyzer (`T1059.007` / `T1566.002`)
- Extracts `<script>` tags (including SVG `href`/`xlink:href`), `<foreignObject>` embedded XHTML containers (recursively dissected), inline `on*=` handlers, SMIL `<animate>`/`<set>` triggers, `<feImage>`, `<use>`, CSS `@import`/`url()`, and hidden `<desc>`/`<metadata>` nodes.
- Recursively decodes `data:text/html;base64,...` and `data:image/svg+xml;base64,...` links up to depth 2.
- **100% Local Pure-JS QR Decoder (`qr-decoder.js`)**: Decodes QR Versions 1–10 (EC levels L/M/Q/H, normal and inverted colors) with GF(256) Reed-Solomon error correction—rasterizing SVG `<rect>`/`<path>` modules purely in JS math (zero browser SVG rendering) and reading embedded raster PNG/JPEG/GIF/WebP data URIs locally.
- Decompresses `.svgz` gzipped vector attachments locally via `DecompressionStream('gzip')`.

### 3. HTML Smuggling & Binary Recovery (`T1027.006` / `T1140`)
- Reconstructs `Blob`, `Uint8Array`/`Int8Array`/`Uint16Array`, `atob()` chunks, byte-array literals, and hidden `<textarea>`/`<meta>`/`<input type="hidden">`/`<template>`/`<noscript>` containers.
- Detects declared MIME vs magic-byte mismatches and auto-pairs `.download` filenames.
- Runs **single-byte XOR brute-forcing (`0x01–0xFF`)** plus script-declared XOR keys against **45+ offset-aware magic-byte signatures** including Windows PE/MZ (`4D 5A`), ZIP/OOXML/JAR (`50 4B 03 04`), RAR4/5, 7z, GZIP, CAB, **ISO-9660 `CD001` (`0x8001`/`0x8801`/`0x9001`)**, VHD/VHDX, LNK, OLE2/MSI, OneNote, CHM, PDF, ELF, Mach-O, and WASM.
- Computes **SHA-256** (Web Crypto with pure-JS FIPS 180-4 fallback for `file://`), **SHA-1**, **MD5**, **Shannon entropy**, and **hex dumps**.
- Safe payload carving downloads exclusively with `.bin.defanged` suffixes.

### 4. Enterprise Reporting & Exports
- Instant **0–100 static risk score** mapped to MITRE ATT&CK technique IDs.
- Automatic IOC extraction & defanging (`hxxps://`, `[.]`, `[@]`).
- One-click exports: **SOC Ticket Markdown**, **JSON report**, **IOC CSV**, and **auto-generated YARA rules**.
- Built-in **code beautifier** and **CyberChef-style Offline Quick Decoder** workbench.

---

## 10 Dedicated Offline Micro-Tools

| Tool | Primary Use Case | Path |
|---|---|---|
| **ClickFix Payload Decoder** | Clipboard hijack + PS `-enc` / MSHTA | [`/tools/clickfix-decoder/`](./tools/clickfix-decoder/index.html) |
| **SVG Phishing Analyzer** | `<script>`, `<foreignObject>`, `data:` URIs | [`/tools/svg-phishing-analyzer/`](./tools/svg-phishing-analyzer/index.html) |
| **HTML Smuggling Extractor** | `Blob`, `Uint8Array`, `atob()`, XOR | [`/tools/html-smuggling-extractor/`](./tools/html-smuggling-extractor/index.html) |
| **HTA Static Deobfuscator** | `.hta`, `ActiveXObject`, `mshta` | [`/tools/hta-deobfuscator/`](./tools/hta-deobfuscator/index.html) |
| **Offline Phishing QR Decoder** | Vector SVG & raster QR quishing | [`/tools/qr-code-decoder/`](./tools/qr-code-decoder/index.html) |
| **PowerShell `-enc` Decoder** | UTF-16LE Base64 + backtick strip | [`/tools/powershell-enc-decoder/`](./tools/powershell-enc-decoder/index.html) |
| **XOR Magic-Byte Brute Forcer** | Keys `0x01–0xFF` ranked by magic | [`/tools/xor-brute-forcer/`](./tools/xor-brute-forcer/index.html) |
| **File Magic Bytes Identifier** | 45+ signatures + entropy | [`/tools/magic-bytes-identifier/`](./tools/magic-bytes-identifier/index.html) |
| **SHA-256 / SHA-1 / MD5 Hasher** | Zero-upload FIPS 180-4 digest | [`/tools/sha256-hash-calculator/`](./tools/sha256-hash-calculator/index.html) |
| **IOC & URL Defanger** | Safe `hxxps://`, `[.]`, `[@]` format | [`/tools/ioc-url-defanger/`](./tools/ioc-url-defanger/index.html) |

---

## 520-Guide Knowledge Base (9 Category Hubs)

All 520 static HTML reference guides include an executive **Direct Answer**, technical specification table, inert defanged snippet, hunting/detection guidance, triage checklist, hardening controls, FAQs, standards references, and valid `TechArticle` + `BreadcrumbList` JSON-LD.

| Category | Guides | Focus |
|---|---|---|
| **ClickFix Lures** | 60 | Turnstile, reCAPTCHA, Zoom/Teams/Word, macOS Terminal, Linux `curl\|sh`, Win+R & Explorer variants |
| **Phishing SVG & Quishing** | 60 | `<foreignObject>`, SMIL, `data:text/html;base64`, vector/raster QR, polyglots, `.svgz`, mail sanitization |
| **HTML Smuggling** | 60 | `Blob`, `Uint8Array`, RC4, WebCrypto AES-GCM, `DecompressionStream`, ISO/VHD/LNK/OneNote/CHM |
| **LOLBins & Execution** | 70 | PowerShell, MSHTA, CMD, rundll32, regsvr32, certutil, msiexec, conhost, osascript, node, python |
| **Obfuscation & Encoding** | 60 | Base64/32/85, hex/unicode/octal, UTF-16LE, XOR/RC4/AES, JSFuck, Packer, homoglyphs, anti-DevTools |
| **File Magic Bytes** | 60 | MZ, ZIP, RAR, 7z, CAB, ISO `CD001`, VHDX, LNK, OLE2/MSI, ELF, Mach-O, WASM, polyglot offsets |
| **Detection Rules** | 60 | Ready-to-tune YARA, Sigma YAML, Defender KQL, Splunk SPL, Elastic EQL, Suricata, Zeek, ASR & SEG |
| **SOC Playbooks & Defense** | 60 | Tier-1/Tier-2 workflows, RunMRU & MotW forensics, WSH/MSHTA GPO/WDAC, CSP, FIDO2, zero-leak SOP |
| **Guides & Comparisons** | 30 | Lureflint vs CyberChef/Notepad++/jsbeautifier/sandboxes, static architecture, self-hosting |

---

## Safe Synthetic Demo Fixtures

All 6 built-in fixtures use reserved `.invalid` domains and harmless strings (`Write-Host`, synthetic `PK` header + dummy text) so teams can test and train safely:

1. **ClickFix Fake Cloudflare Turnstile** (`verify-human-turnstile-demo.html`)
2. **Weaponized SVG + `<foreignObject>` + `data:text/html;base64`** (`invoice-preview-demo.svg`)
3. **Vector SVG QR Code (Quishing)** (`mfa-reset-qr-demo.svg` → decodes `https://mfa-demo.invalid/r`)
4. **HTML Smuggling (XOR `0x42` ZIP Blob)** (`shared-contract-smuggle-demo.html`)
5. **HTA Application + ActiveX + `execCommand('copy')`** (`update-agent-demo.hta`)
6. **Multi-Stage Combined SOC Drill** (`combined-soc-drill.html`)

---

## Project Architecture & Quick Deploy (GitHub Pages)

```text
.
├── CNAME                       # Custom domain binding (www.lureflint.com)
├── index.html                  # Flagship interactive dissector + animated SVG hero
├── 404.html                    # Root-relative custom GitHub Pages 404 page
├── site.config.json            # Central domain, basePath, email, Donate, AdSense config
├── assets/
│   ├── css/styles.css          # Dark/light responsive UI + circular % scroll-to-top
│   ├── js/                     # crypto-utils, qr-decoder, dissector, samples, app
│   ├── svg/                    # Brand logos, og-image.svg & animated README SVGs
│   ├── icons/                  # Multi-resolution PNG favicons & PWA icons
│   └── search-index.json       # Instant client-side search index across 520 guides
├── tools/                      # 10 standalone offline micro-tool landing pages
├── categories/                 # 9 category hub pages
├── guides/                     # Searchable directory + 22 paginated crawlable pages
├── posts/                      # 520 static HTML technical guides
├── samples/                    # Safe synthetic fixtures gallery
├── about/ contact/ privacy-policy/ terms/ cookie-policy/ editorial-policy/
├── disclaimer/ security/ methodology/ faq/ changelog/ sitemap/
├── sitemap.xml (+8 children)   # Partitioned XML Sitemap Index (576 URLs)
├── robots.txt • feed.xml • llms.txt • ads.txt • site.webmanifest • .nojekyll
├── .well-known/security.txt    # RFC 9116 security disclosure file
├── .github/workflows/pages.yml # Automated GitHub Pages deployment workflow
└── build/                      # Zero-dependency Python site builder & QA auditors
```

### 1. Configure Your Live URL & Rebuild
Edit [`site.config.json`](./site.config.json):
- Set `"domain"` (e.g. `https://xpert4cyber.github.io/lureflint` or your custom domain)
- Set `"basePath"` (`"/lureflint"` for a project subpath, or `""` for a custom domain / user root)
- Update `"repoUrl"`, `"indexNowKey"`, and optionally `"adsensePublisherId"` + `"adsenseEnabled"`
- Rebuild all 578 pages and sitemaps:

```bash
python build/build_site.py
python build/predeploy_audit.py
```

### 2. Deploy on GitHub Pages
- **Option A (Branch):** Push to `main` → **Settings → Pages → Deploy from a branch → `main` / `(root)`**.
- **Option B (Actions):** Set **Settings → Pages → Source → GitHub Actions** (uses `.github/workflows/pages.yml`).

### 3. Activate Contact Form (One-Time)
The `/contact/` form uses **FormSubmit.co** pointing to `xpert4cyber@gmail.com`. After deploying live, submit one test message and click the one-time confirmation email sent to Gmail to enable delivery.

---

## Security Guarantees

- **Zero `eval()`, zero `new Function()`, zero `<iframe>` rendering** of untrusted input.
- **XSS-escaped UI rendering** for every finding, snippet, decoded string, and hex preview.
- **Pure-math SVG QR rasterization** — untrusted SVG XML is never mounted in `<img>` or DOM.
- **Zero outbound network calls** during analysis (`fetch()` is used exclusively to load the local static `assets/search-index.json` on `/guides/` search).
- **Works over `file://`** on air-gapped jump hosts with pure-JS SHA-256 fallback.

---

## Frequently Asked Questions

<details>
<summary>Does Lureflint execute or upload any phishing file I drop into it?</summary>
No. Everything is parsed purely as inert text in local browser memory. Zero bytes are uploaded to any server, and zero untrusted code is executed or rendered.
</details>

<details>
<summary>Can it decode QR codes inside phishing .svg files offline?</summary>
Yes. Vector <code>&lt;rect&gt;</code> and <code>&lt;path&gt;</code> QR grids are converted to numeric bitmaps in pure JS math and decoded via an embedded Reed-Solomon GF(256) decoder—no CDN libraries and no SVG rendering.
</details>

<details>
<summary>Can I run Lureflint on an internal intranet or air-gapped SOC VM?</summary>
Yes. It is pure static HTML, CSS, and zero-dependency JavaScript. Clone or host the directory on any static server or open <code>index.html</code> locally.
</details>

---

## Support & Attribution

- **Live Domain:** [https://www.lureflint.com](https://www.lureflint.com)
- **Developed by:** [Xpert4Cyber](https://github.com/xpert4cyber)
- **Contact & Disclosures:** [`xpert4cyber@gmail.com`](mailto:xpert4cyber@gmail.com) · [Security Policy](./security/index.html)
- **Support This Project:** [Donate via PayPal](https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G)
- **Launch & AdSense Checklist:** See [`ADSENSE_AND_SEO_LAUNCH.md`](./ADSENSE_AND_SEO_LAUNCH.md) for progressive sitemap submission guidance and AdSense setup steps.

> **Defensive Use Only:** Lureflint and its knowledge base are intended strictly for authorized defensive cybersecurity operations, incident response, threat hunting, and education.
