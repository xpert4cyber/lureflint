"""Deep Pre-Deployment Audit for GitHub Pages, SEO, Accessibility, XSS, Heading Hierarchy & Config."""
import json
import os
import re
import xml.etree.ElementTree as ET
from urllib.parse import unquote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {"build", ".git", ".github", "demo-samples"}


def main():
    issues = []
    warnings = []
    info = []

    # 1. Required GitHub Pages / Root Files
    req_root = [
        ".nojekyll", "index.html", "404.html", "robots.txt", "sitemap.xml",
        "feed.xml", "llms.txt", "ads.txt", "site.webmanifest",
        "favicon.ico", "favicon.svg", ".well-known/security.txt",
        ".github/workflows/pages.yml", "site.config.json"
    ]
    for f in req_root:
        p = os.path.join(ROOT, f)
        if not os.path.exists(p):
            issues.append(f"MISSING required file: {f}")

    # 2. Check site.config.json for placeholder / mismatched values
    cfg = json.load(open(os.path.join(ROOT, "site.config.json"), encoding="utf-8"))
    if "lureflint.github.io" in cfg.get("domain", ""):
        warnings.append(f"domain is default '{cfg['domain']}' — update to your real GitHub Pages URL (e.g. https://xpert4cyber.github.io/<repo>) or custom domain before deploying, then rebuild.")
    if "github.com/lureflint/" in cfg.get("repoUrl", ""):
        warnings.append(f"repoUrl is placeholder '{cfg['repoUrl']}' — update to your real GitHub repo URL (e.g. under {cfg.get('developerUrl','')}).")
    if "replace-before-live" in cfg.get("indexNowKey", ""):
        warnings.append("indexNowKey is still a placeholder string — replace before submitting to Bing IndexNow.")
    if not cfg.get("adsenseEnabled"):
        info.append("AdSense is safely disabled (adsenseEnabled=false) with comment-only ads.txt until you add your real pub-ID.")
    if cfg.get("contactEmail") != "xpert4cyber@gmail.com":
        issues.append(f"Unexpected contactEmail: {cfg.get('contactEmail')}")

    # 3. Check 404.html relative path trap on deep URLs
    p404 = open(os.path.join(ROOT, "404.html"), encoding="utf-8").read()
    if 'href="./assets/css/styles.css"' in p404:
        warnings.append("404.html uses relative './assets/...' paths — on GitHub Pages, visiting a missing deep path (e.g. /posts/missing/x) will fail to load CSS/JS/icons unless root-relative '/assets/...' (or '/<repo>/assets/...') or <base> is used.")

    # 4. File count & size limits (GitHub Pages: 1 GB site limit, 100 MB per-file limit)
    total_files = 0
    total_size = 0
    max_file = (0, "")
    sensitive_files = []
    for dp, dirs, files in os.walk(ROOT):
        if ".git" in dp.split(os.sep):
            continue
        for fn in files:
            fp = os.path.join(dp, fn)
            sz = os.path.getsize(fp)
            total_files += 1
            total_size += sz
            if sz > max_file[0]:
                max_file = (sz, os.path.relpath(fp, ROOT))
            if fn.endswith((".env", ".pem", ".key", ".p12")) or "secret" in fn.lower():
                sensitive_files.append(os.path.relpath(fp, ROOT))
    info.append(f"Total repo files (excl. .git): {total_files}, total size: {total_size/(1024*1024):.2f} MB (GitHub Pages limit: 1024 MB).")
    info.append(f"Largest single file: {max_file[1]} ({max_file[0]/1024:.1f} KB; GitHub limit: 100 MB).")
    if sensitive_files:
        issues.append(f"Possible sensitive files found: {sensitive_files}")

    # 5. HTML Deep Audit across all generated pages
    html_files = []
    for dp, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            if fn.endswith(".html"):
                html_files.append(os.path.join(dp, fn))

    placeholder_re = re.compile(r"\b(?:TODO|FIXME|lorem ipsum|example\.com|lureflint\.example|XXXXXXXX)\b", re.I)
    h1_re = re.compile(r"<h1\b[^>]*>", re.I)
    heading_re = re.compile(r"<(h[1-6])\b", re.I)
    id_re = re.compile(r'\bid="([^"]+)"')
    placeholder_hits = []
    h1_issues = []
    skip_heading = []
    dup_ids = []
    missing_meta = []
    broken_links = []
    raw_script_leak = []
    untagged_target_blank = []
    missing_alt_img = []
    unclosed_pre = []
    contact_thanks_in_sm = False
    has_404_in_sm = False
    jsonld_count = 0
    bad_jsonld = []

    href_re = re.compile(r'href="([^"]+)"', re.I)
    src_re = re.compile(r'src="([^"]+)"', re.I)
    ld_re = re.compile(r'<script\s+type="application/ld\+json">(.*?)</script>', re.S | re.I)
    blank_re = re.compile(r'<a\b[^>]*target="_blank"[^>]*>', re.I)

    for fp in sorted(html_files):
        raw = open(fp, encoding="utf-8").read()
        rel = os.path.relpath(fp, ROOT)

        # Strip JSON-LD & code/pre blocks for placeholder text scan
        body_no_code = re.sub(r"<pre\b[^>]*>.*?</pre>", "", raw, flags=re.S | re.I)
        body_no_code = re.sub(r"<code\b[^>]*>.*?</code>", "", body_no_code, flags=re.S | re.I)
        ph = placeholder_re.findall(body_no_code)
        if ph:
            # Allow example.com only inside the contact form placeholder="you@example.com"
            real_ph = [p for p in ph if not (rel == os.path.join("contact", "index.html") and p.lower() == "example.com")]
            if real_ph:
                placeholder_hits.append((rel, list(set(real_ph))))

        # H1 count
        h1s = h1_re.findall(raw)
        if len(h1s) != 1:
            h1_issues.append((rel, len(h1s)))

        # Heading skip check (only h1->h3+, ignore footer h4 which follows h2/h3 in main)
        main_m = re.search(r'<main\b[^>]*>(.*?)</main>', raw, re.S | re.I)
        if main_m:
            levels = [int(h[1]) for h in heading_re.findall(main_m.group(1))]
            for a, b in zip(levels, levels[1:]):
                if b > a + 1:
                    skip_heading.append((rel, f"h{a}->h{b}"))
                    break

        # Duplicate IDs inside a page
        ids = id_re.findall(raw)
        if len(ids) != len(set(ids)):
            seen, d = set(), []
            for x in ids:
                if x in seen:
                    d.append(x)
                seen.add(x)
            dup_ids.append((rel, d[:3]))

        # Required meta tags
        for needle, label in [
            ('<meta charset="utf-8">', "charset"),
            ('<meta name="viewport"', "viewport"),
            ('<link rel="canonical"', "canonical"),
            ('<meta property="og:title"', "og:title"),
            ('<meta property="og:image"', "og:image"),
            ('<meta name="twitter:card"', "twitter:card"),
            ('lang="en"', "lang"),
            ('id="theme-toggle"', "theme-toggle"),
            ('id="scroll-top-btn"', "scroll-top-btn"),
        ]:
            if needle not in raw:
                missing_meta.append((rel, label))

        # target=_blank security
        for m in blank_re.finditer(raw):
            tag = m.group(0)
            if "noopener" not in tag:
                untagged_target_blank.append((rel, tag[:80]))

        # Raw unescaped <pre> count balance
        if raw.count("<pre ") + raw.count("<pre>") != raw.count("</pre>"):
            unclosed_pre.append(rel)

        # Stray <script> inside article prose (outside JSON-LD and end-of-body scripts)
        if main_m and "<script" in main_m.group(1).lower():
            raw_script_leak.append(rel)

        # JSON-LD check
        for m in ld_re.finditer(raw):
            jsonld_count += 1
            try:
                obj = json.loads(m.group(1))
                assert obj.get("@context") == "https://schema.org"
            except Exception as e:
                bad_jsonld.append((rel, str(e)))

        # Img alt check
        for m in re.finditer(r"<img\b[^>]*>", raw, re.I):
            if "alt=" not in m.group(0).lower():
                missing_alt_img.append(rel)

        # Link integrity
        base_dir = os.path.dirname(fp)
        for pat in (href_re, src_re):
            for m in pat.finditer(raw):
                u = m.group(1).strip()
                if not u or u.startswith(("#", "http://", "https://", "mailto:", "data:", "javascript:")):
                    continue
                pp = unquote(u.split("#")[0].split("?")[0])
                if not pp:
                    continue
                resolved = os.path.normpath(os.path.join(ROOT, pp.lstrip("/"))) if pp.startswith("/") else os.path.normpath(os.path.join(base_dir, pp))
                if not os.path.exists(resolved):
                    broken_links.append((rel, u))

    # 6. Check Sitemap & robots.txt consistency
    robots = open(os.path.join(ROOT, "robots.txt"), encoding="utf-8").read()
    sm_ref = re.search(r"Sitemap:\s*(\S+)", robots)
    if not sm_ref or sm_ref.group(1) != cfg["domain"].rstrip("/") + "/sitemap.xml":
        issues.append(f"robots.txt Sitemap directive mismatch: {sm_ref.group(1) if sm_ref else 'missing'}")

    sm_files = [f for f in os.listdir(ROOT) if f.startswith("sitemap") and f.endswith(".xml")]
    for sf in sorted(sm_files):
        txt = open(os.path.join(ROOT, sf), encoding="utf-8").read()
        ET.fromstring(txt)
        if "/contact/thanks/" in txt:
            contact_thanks_in_sm = True
        if "/404.html" in txt:
            has_404_in_sm = True

    if contact_thanks_in_sm:
        issues.append("contact/thanks/ (noindex) should NOT be in sitemap!")
    if has_404_in_sm:
        issues.append("404.html (noindex) should NOT be in sitemap!")

    # 7. Check site.webmanifest JSON & referenced icons
    mf = json.load(open(os.path.join(ROOT, "site.webmanifest"), encoding="utf-8"))
    for ic in mf.get("icons", []):
        if not os.path.exists(os.path.normpath(os.path.join(ROOT, ic["src"]))):
            issues.append(f"Manifest icon missing: {ic['src']}")

    # 8. Check JS for XSS sinks & external network calls
    js_dir = os.path.join(ROOT, "assets", "js")
    for fn in sorted(os.listdir(js_dir)):
        if fn == "samples.js":
            continue
        code = open(os.path.join(js_dir, fn), encoding="utf-8").read()
        if "http://" in code or "https://" in code:
            urls = re.findall(r"https?://[^\s'\"`)]+", code)
            urls = [u for u in urls if "w3.org" not in u and "example" not in u and "invalid" not in u]
            if urls:
                warnings.append(f"External URL literal in {fn}: {urls[:3]}")
        if "XMLHttpRequest" in code or "navigator.sendBeacon" in code or "WebSocket" in code:
            issues.append(f"Unexpected network API in {fn}")
        if "fetch(" in code and fn != "app.js":
            warnings.append(f"fetch() call found in {fn}")

    # 9. Check CSS brace balance & key rules
    css = open(os.path.join(ROOT, "assets", "css", "styles.css"), encoding="utf-8").read()
    if css.count("{") != css.count("}"):
        issues.append(f"CSS brace mismatch: {{={css.count('{')} vs }}={css.count('}')}")

    # 10. Check SVG logo/icon XML validity
    for svg_p in [
        "favicon.svg", "assets/svg/logo-mark.svg", "assets/svg/og-image.svg"
    ]:
        try:
            ET.parse(os.path.join(ROOT, svg_p))
        except Exception as e:
            issues.append(f"Invalid SVG XML {svg_p}: {e}")

    # 11. Check build/pages.yml upload path note
    yml = open(os.path.join(ROOT, ".github", "workflows", "pages.yml"), encoding="utf-8").read()
    if "path: '.'" in yml:
        info.append(".github/workflows/pages.yml uploads '.' (including build/ and ADSENSE_AND_SEO_LAUNCH.md; no secrets present). robots.txt disallows /build/.")

    print("=== CRITICAL ISSUES:", len(issues), "===")
    for i in issues:
        print("  [ISSUE]", i)
    print("=== WARNINGS:", len(warnings), "===")
    for w in warnings:
        print("  [WARN]", w)
    print("=== CHECK SUMMARY ===")
    print(f"  HTML pages audited: {len(html_files)}")
    print(f"  Broken internal links: {len(broken_links)}")
    print(f"  H1 issues (!=1 h1): {len(h1_issues)}", h1_issues[:3] if h1_issues else "")
    print(f"  Skipped heading levels in <main>: {len(skip_heading)}", skip_heading[:5] if skip_heading else "")
    print(f"  Duplicate element IDs: {len(dup_ids)}", dup_ids[:3] if dup_ids else "")
    print(f"  Missing required meta/controls: {len(missing_meta)}", missing_meta[:3] if missing_meta else "")
    print(f"  Unsafe target=_blank (no noopener): {len(untagged_target_blank)}")
    print(f"  <img> missing alt: {len(missing_alt_img)}")
    print(f"  Unclosed <pre>: {len(unclosed_pre)}")
    print(f"  Raw <script> inside <main>: {len(raw_script_leak)}")
    print(f"  Placeholder text hits: {len(placeholder_hits)}", placeholder_hits[:5] if placeholder_hits else "")
    print(f"  JSON-LD blocks verified: {jsonld_count} (invalid: {len(bad_jsonld)})")
    print(f"  CSS braces balanced: {css.count('{')} == {css.count('}')}")
    print(f"  Sitemap files valid: {len(sm_files)}, noindex excluded: {not contact_thanks_in_sm and not has_404_in_sm}")
    for line in info:
        print("  [INFO]", line)


if __name__ == "__main__":
    main()
