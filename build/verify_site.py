"""Comprehensive QA, SEO, Link Integrity, JSON-LD & XML Validator for Lureflint."""
import json
import os
import re
import xml.etree.ElementTree as ET
from urllib.parse import unquote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {"build", ".git", ".github"}


def iter_html_files():
    for dp, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            if fn.endswith(".html"):
                yield os.path.join(dp, fn)


def main():
    html_files = sorted(iter_html_files())
    print(f"Total HTML files: {len(html_files)}")

    titles = {}
    descs = {}
    dup_titles = []
    dup_descs = []
    bad_jsonld = []
    missing_canon = []
    missing_scroll = []
    missing_favicon = []
    broken_links = []
    total_bytes = 0
    post_word_counts = []
    checked_links = 0

    title_re = re.compile(r"<title>(.*?)</title>", re.S | re.I)
    desc_re = re.compile(r'<meta\s+name="description"\s+content="([^"]*)"', re.I)
    canon_re = re.compile(r'<link\s+rel="canonical"\s+href="([^"]*)"', re.I)
    ld_re = re.compile(r'<script\s+type="application/ld\+json">(.*?)</script>', re.S | re.I)
    href_re = re.compile(r'href="([^"]+)"', re.I)
    src_re = re.compile(r'src="([^"]+)"', re.I)

    for fp in html_files:
        raw = open(fp, "r", encoding="utf-8").read()
        total_bytes += len(raw.encode("utf-8"))
        rel_fp = os.path.relpath(fp, ROOT)
        is_404 = rel_fp == "404.html"

        tm = title_re.search(raw)
        if tm:
            t = tm.group(1).strip()
            if t in titles and not is_404:
                dup_titles.append((t, titles[t], rel_fp))
            titles[t] = rel_fp

        dm = desc_re.search(raw)
        if dm:
            d = dm.group(1).strip()
            if d in descs and not is_404:
                dup_descs.append((d[:60], descs[d], rel_fp))
            descs[d] = rel_fp

        if not canon_re.search(raw):
            missing_canon.append(rel_fp)
        if 'id="scroll-top-btn"' not in raw:
            missing_scroll.append(rel_fp)
        if 'favicon.svg' not in raw or 'favicon.ico' not in raw:
            missing_favicon.append(rel_fp)

        for m in ld_re.finditer(raw):
            try:
                parsed = json.loads(m.group(1))
                assert parsed.get("@context") == "https://schema.org"
                assert "@graph" in parsed or "@type" in parsed
            except Exception as e:
                bad_jsonld.append((rel_fp, str(e)))

        if rel_fp.startswith("posts" + os.sep):
            main_m = re.search(r'<div class="article-main">(.*?)</div>\s*<aside', raw, re.S)
            if main_m:
                txt = re.sub(r"<[^>]+>", " ", main_m.group(1))
                post_word_counts.append(len(txt.split()))

        base_dir = os.path.dirname(fp)
        for pat in (href_re, src_re):
            for m in pat.finditer(raw):
                url = m.group(1).strip()
                if not url or url.startswith(("#", "http://", "https://", "mailto:", "data:", "javascript:")):
                    continue
                if url.startswith("{{"):
                    continue
                path_part = unquote(url.split("#")[0].split("?")[0])
                if not path_part:
                    continue
                target = os.path.normpath(os.path.join(base_dir, path_part))
                checked_links += 1
                if not os.path.exists(target):
                    broken_links.append((rel_fp, url))

    # Validate XML sitemaps and RSS
    xml_files = sorted([f for f in os.listdir(ROOT) if (f.startswith("sitemap") and f.endswith(".xml")) or f == "feed.xml"])
    all_sm_locs = set()
    sm_dups = 0
    deprecated_tags = 0
    xml_errors = []
    for xf in xml_files:
        xp = os.path.join(ROOT, xf)
        raw_x = open(xp, "r", encoding="utf-8").read()
        if "<priority>" in raw_x or "<changefreq>" in raw_x:
            deprecated_tags += 1
        try:
            tree = ET.parse(xp)
            root_el = tree.getroot()
            if xf.startswith("sitemap-") and xf.endswith(".xml"):
                for el in root_el.iter():
                    if el.tag.endswith("loc") and el.text:
                        if el.text in all_sm_locs:
                            sm_dups += 1
                        all_sm_locs.add(el.text)
        except Exception as e:
            xml_errors.append((xf, str(e)))

    # Validate search-index.json
    idx = json.load(open(os.path.join(ROOT, "assets", "search-index.json"), "r", encoding="utf-8"))

    # Quick JS safety check on our own JS assets
    unsafe_hits = []
    for fn in os.listdir(os.path.join(ROOT, "assets", "js")):
        if fn == "samples.js":
            continue
        code = open(os.path.join(ROOT, "assets", "js", fn), "r", encoding="utf-8").read()
        if re.search(r"\beval\s*\(|new\s+Function\s*\(|<iframe", code):
            unsafe_hits.append(fn)

    print(f"Total site HTML size: {total_bytes / (1024*1024):.2f} MB")
    print(f"Checked internal links/assets: {checked_links}  |  Broken: {len(broken_links)}")
    if broken_links:
        for b in broken_links[:10]:
            print("  BROKEN:", b)
    print(f"Unique titles: {len(titles)}  |  Duplicate titles: {len(dup_titles)}")
    print(f"Unique descriptions: {len(descs)}  |  Duplicate descriptions: {len(dup_descs)}")
    if dup_titles:
        print("  DUP TITLES:", dup_titles[:5])
    if dup_descs:
        print("  DUP DESCS:", dup_descs[:5])
    print(f"Missing canonical: {len(missing_canon)}  |  Missing scroll-top: {len(missing_scroll)}  |  Missing favicon: {len(missing_favicon)}")
    print(f"Invalid JSON-LD blocks: {len(bad_jsonld)}")
    if post_word_counts:
        print(f"Post word counts: n={len(post_word_counts)}, min={min(post_word_counts)}, avg={sum(post_word_counts)//len(post_word_counts)}, max={max(post_word_counts)}")
    print(f"XML files: {len(xml_files)}  |  Errors: {len(xml_errors)}  |  Sitemap URLs: {len(all_sm_locs)}  |  Duplicates: {sm_dups}  |  Deprecated tags: {deprecated_tags}")
    print(f"Search index entries: {len(idx)}")
    print(f"Unsafe JS patterns in core engine: {unsafe_hits}")


if __name__ == "__main__":
    main()
