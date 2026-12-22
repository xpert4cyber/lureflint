import os, re, xml.etree.ElementTree as ET
ROOT = r"c:\Users\think\Downloads\PH"
svgs = [
    "favicon.svg",
    "assets/svg/logo-mark.svg",
    "assets/svg/og-image.svg",
    "assets/svg/readme-banner.svg",
    "assets/svg/readme-pipeline.svg",
    "assets/svg/readme-metrics.svg",
]
for s in svgs:
    ET.parse(os.path.join(ROOT, s))
    print("OK SVG:", s)

md = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
links = re.findall(r"(?:\]\(|href=\"|src=\")(\./[^\"#)\s]+)", md)
missing = [u for u in links if not os.path.exists(os.path.normpath(os.path.join(ROOT, u)))]
print(f"README relative links checked: {len(links)} | Missing: {len(missing)}")
for m in missing:
    print("  MISSING:", m)
