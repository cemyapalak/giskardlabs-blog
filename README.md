# giskardlabs.io

Static engineering and security research site for `giskardlabs.io` (`Giskard Labs` · Cem Alp Yapalak).

All deployable files live in `public/`. Internal planning files (`PROJECT_BRIEF.md`, `MASTER_PLAN.md`) stay outside the webroot and are excluded via `.gitignore`.

## Security & OPSEC Policy

- Never publish personal email addresses, phone numbers, or raw `mailto:` links in `public/` HTML, JSON-LD, XML feeds, or `llms.txt`.
- Use authenticated channels (LinkedIn, GitHub) or a disposable Cloudflare Email Routing domain alias + optional PGP fingerprint.
- Keep zero third-party JS, zero external fonts, and zero trackers.

## Pre-Publish Verification

Run the automated verification gate locally before every commit (also enforced in `.github/workflows/verify.yml`):

```bash
python3 scripts/verify.py
```

It validates NDA/OPSEC/Rule #0 compliance, De-AI checks, strict CSP hygiene, internal links, JSON-LD and XML feeds, cross-index sync (`index.html`, `sitemap.xml`, `atom.xml`, `llms.txt`, `index.md`), and real compilation of embedded C (`-std=c11 -Wall -Wextra -Werror`) and shell (`bash -n`) code snippets.

## Local Preview

```bash
python3 -m http.server 8787 --bind 127.0.0.1 -d public
```

Open `http://127.0.0.1:8787/`.

## Included SEO & AI Discoverability Files

- `public/index.html` — Semantic static HTML with Schema.org `JSON-LD` (`WebSite`, `Organization`, `Person`), OpenGraph, Twitter Card, and Atom feed autodiscovery.
- `public/llms.txt` — Clean Markdown index for LLM agents and AI search engines.
- `public/robots.txt` — Explicit `Allow: /` for standard and AI search crawlers (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`).
- `public/sitemap.xml` — XML sitemap for Google Search Console and Bing Webmaster Tools.
- `public/atom.xml` — Atom 1.0 feed ready for published lab write-ups.
- `public/_headers` — Strict CSP (`script-src 'self'; style-src 'self'; default-src 'none'`), HSTS, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer` (applied automatically on Cloudflare Pages; mirror via Cloudflare Response Header Transform Rules if serving from GitHub Pages).

## Updating Content

1. **Activate X (Twitter) & GitHub (`rel="me"`):** Uncomment the X/Twitter and GitHub blocks in `public/index.html` (`Contact & Feeds`), add both URLs to `sameAs` in `public/index.html` (`JSON-LD`), and update `public/llms.txt`.
2. **Publish Lab #2 (NVIDIAScape):** Add `public/notes/nvidiascape-container-hardening/index.html` + `index.md`, link it in `public/index.html`, add entries to `public/atom.xml`, `public/sitemap.xml`, `public/llms.txt`, and create `verification/nvidiascape-container-hardening.md`.
3. **Optional Zola migration (V2):** Once publishing 3+ Markdown posts, run `brew install zola` to automate HTML generation, syntax highlighting, `sitemap.xml`, and `atom.xml` with zero `npm` dependencies.
