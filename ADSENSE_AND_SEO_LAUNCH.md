# Lureflint — Live Deployment, SEO & AdSense Launch Guide

## What Is Built
- **Brand:** `Lureflint` (verified zero web collisions on launch build)
- **Live Interactive Tool:** `index.html` + 10 standalone micro-tools under `/tools/`
- **Knowledge Base:** **520 unique static HTML technical guides** under `/posts/` across 9 category hubs (`/categories/`) and 22 paginated `/guides/` index pages
- **Trust & Legal Pages:** About, Contact, Privacy Policy, Terms, Cookie Policy, Editorial Policy, Disclaimer, Security Policy, Methodology, FAQ, Changelog, HTML Sitemap, Custom 404
- **SEO & Discovery:** `sitemap.xml` (index across 8 child sitemaps), `robots.txt`, `feed.xml`, `llms.txt`, `site.webmanifest`, `.well-known/security.txt`, `.nojekyll`, `ads.txt`

## 1. Replace Configuration Before Going Live
Edit [`site.config.json`](./site.config.json):
1. Set `"domain"` to your final live URL (e.g., `https://lureflint.com` or `https://YOUR_USER.github.io/YOUR_REPO`).
2. **FormSubmit.co One-Time Activation:** After deploying live, submit one test message on `/contact/` and click the one-time confirmation email sent to `xpert4cyber@gmail.com` to activate delivery. You may optionally swap the email address in the form action with FormSubmit's opaque endpoint hash after activation.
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
Google's **Scaled Content Abuse** policy penalizes publishing large volumes of templated or thin pages on brand-new domains simultaneously. Even though all 520 guides here carry unique technical specs, rules, and prose, consider:
1. Submit `sitemap-pages.xml`, `sitemap-tools.xml`, and `sitemap-posts-1.xml` first in **Google Search Console** & **Bing Webmaster Tools**.
2. Monitor crawl coverage and indexing quality over 2–4 weeks, enriching top-performing guides with screenshots, real anonymized case notes, and original YARA benchmarks.
3. Submit remaining `sitemap-posts-2.xml` .. `sitemap-posts-6.xml` steadily as authority and brand mentions grow.
