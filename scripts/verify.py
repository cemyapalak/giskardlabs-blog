#!/usr/bin/env python3
"""
giskardlabs.io Pre-Publish Verification Gate
Runs locally and in GitHub Actions CI. Exits non-zero on any failure.

Gates:
  1. NDA / OPSEC / Rule #0 Zero-Leak Scanner
  2. De-AI & Human Voice Scanner
  3. Strict CSP & External Dependency Hygiene
  4. Internal Link & Asset Integrity
  5. JSON-LD, XML (sitemap/atom) & Cross-Index Consistency
  6. Real Code Compilation (C with -std=c11 -Wall -Wextra -Werror, bash -n, JSON)
  7. Visual Diagram Standard (>= 1 inline SVG diagram per article, zero external raster images)
  8. .gitignore OPSEC Guard
"""

import html as html_lib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = ROOT / "public"
VERIFICATION_DIR = ROOT / "verification"
LOCAL_DENYLIST = ROOT / ".opsec-denylist.txt"

# Generic public-safe PII / contact exposure patterns (specific NDA rules live in gitignored .opsec-denylist.txt)
GENERIC_PII_PATTERNS = [
    r"mailto:",
    r"\b[A-Za-z0-9._%+-]+@(?:gmail|yahoo|outlook|hotmail|icloud|proton(?:mail)?)\.com\b",
    r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b",
]

FORBIDDEN_DEAI_PATTERNS = [
    r"\bleverag(?:e|ed|ing|es)\b",
    r"\bholistic\b",
    r"\bpivotal\b",
    r"\bdelv(?:e|ed|ing|es)\b",
    r"\bcutting-edge\b",
    r"\boperationaliz(?:e|ed|ing)\b",
    r"\benablement\b",
    r"\bsubstantially\b",
    r"\bspearhead(?:ed|ing)?\b",
    r"\bpassionate\b",
    r"\bsynergy\b",
    r"\bseamless(?:ly)?\b",
    r"\binnovative\b",
    r"\u2014",  # em-dash
]

FORBIDDEN_EXTERNAL_PATTERNS = [
    r"fonts\.googleapis\.com",
    r"fonts\.gstatic\.com",
    r"google-analytics\.com",
    r"googletagmanager\.com",
    r"cdn\.jsdelivr\.net",
    r"unpkg\.com",
]

TEXT_SUFFIXES = {".html", ".css", ".js", ".txt", ".md", ".xml", ".svg", ".json", ""}

errors = []
warnings = []
checks_passed = []


def fail(gate, msg):
    errors.append(f"[{gate}] {msg}")


def warn(gate, msg):
    warnings.append(f"[{gate}] {msg}")


def ok(gate, msg):
    checks_passed.append(f"[{gate}] {msg}")


def iter_public_text_files():
    for p in sorted(PUBLIC.rglob("*")):
        if p.is_file() and (p.suffix in TEXT_SUFFIXES or p.name in {"_headers", "CNAME"}):
            yield p


def load_opsec_patterns():
    patterns = list(GENERIC_PII_PATTERNS)
    if LOCAL_DENYLIST.is_file():
        for line in LOCAL_DENYLIST.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                patterns.append(s)
    elif os.environ.get("CI") != "true":
        fail("OPSEC", "Missing local private denylist: .opsec-denylist.txt")
    return patterns


def gate_1_and_2_content_scanners():
    forbidden_public_files = {
        "PROJECT_BRIEF.md",
        "MASTER_PLAN.md",
        "STRATEGY_HANDOFF.md",
        "VERIFICATION_PROTOCOL.md",
        ".opsec-denylist.txt",
    }
    for p in PUBLIC.rglob("*"):
        if p.name in forbidden_public_files:
            fail("OPSEC", f"Internal file leaked into public/: {p.relative_to(ROOT)}")

    opsec_rx = [re.compile(pat, re.IGNORECASE) for pat in load_opsec_patterns()]
    deai_rx = [re.compile(pat, re.IGNORECASE) for pat in FORBIDDEN_DEAI_PATTERNS]
    ext_rx = [re.compile(pat, re.IGNORECASE) for pat in FORBIDDEN_EXTERNAL_PATTERNS]

    for f in iter_public_text_files():
        rel = f.relative_to(ROOT)
        content = f.read_text(encoding="utf-8")
        for rx in opsec_rx:
            m = rx.search(content)
            if m:
                fail("OPSEC", f"{rel}: matched forbidden pattern `{m.group(0)}`")
        for rx in deai_rx:
            m = rx.search(content)
            if m:
                fail("DE-AI", f"{rel}: matched banned term/punctuation `{m.group(0)}`")
        for rx in ext_rx:
            m = rx.search(content)
            if m:
                fail("CSP-EXT", f"{rel}: external dependency reference `{m.group(0)}`")

    if not any(e.startswith("[OPSEC]") for e in errors):
        ok("OPSEC", "Zero personal contact, NDA, vendor/BOM, or internal file leaks in public/")
    if not any(e.startswith("[DE-AI]") for e in errors):
        ok("DE-AI", "Zero banned AI buzzwords or em-dashes in public/")


def gate_3_csp_and_security():
    headers_path = PUBLIC / "_headers"
    if not headers_path.exists():
        fail("SECURITY", "Missing public/_headers")
    else:
        hdr = headers_path.read_text(encoding="utf-8")
        for req in [
            "Content-Security-Policy:",
            "default-src 'none'",
            "script-src 'self'",
            "style-src 'self'",
            "Strict-Transport-Security:",
            "X-Content-Type-Options: nosniff",
            "X-Frame-Options: DENY",
            "Referrer-Policy:",
        ]:
            if req not in hdr:
                fail("SECURITY", f"public/_headers missing required directive: {req}")
        if "'unsafe-inline'" in hdr or "'unsafe-eval'" in hdr:
            fail("SECURITY", "public/_headers must not contain unsafe-inline or unsafe-eval")

    script_tag_rx = re.compile(r"<script([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)
    inline_style_rx = re.compile(r'\sstyle\s*=\s*["\']', re.IGNORECASE)

    for f in sorted(PUBLIC.rglob("*.html")):
        rel = f.relative_to(ROOT)
        text = f.read_text(encoding="utf-8")
        if inline_style_rx.search(text):
            fail("CSP", f"{rel}: inline style= attribute violates strict style-src 'self'")
        for attrs, body in script_tag_rx.findall(text):
            if 'type="application/ld+json"' in attrs:
                continue
            if body.strip():
                fail("CSP", f"{rel}: inline executable <script> violates strict script-src 'self'")
            src_m = re.search(r'src\s*=\s*"([^"]+)"', attrs)
            if not src_m or not src_m.group(1).startswith("/"):
                fail("CSP", f"{rel}: external or missing script src in <script{attrs}>")

    if not any(e.startswith(("[SECURITY]", "[CSP]", "[CSP-EXT]")) for e in errors):
        ok("SECURITY", "Strict CSP (zero inline scripts/styles, zero external assets) & security headers verified")


def resolve_local_url(url_path):
    clean = url_path.split("#", 1)[0].split("?", 1)[0]
    if not clean or clean == "/":
        return PUBLIC / "index.html"
    rel = clean.lstrip("/")
    candidate = PUBLIC / rel
    if candidate.is_file():
        return candidate
    if candidate.is_dir() and (candidate / "index.html").is_file():
        return candidate / "index.html"
    return None


def gate_4_links():
    attr_rx = re.compile(r'(?:href|src)="([^"]+)"')
    checked = 0
    for f in sorted(PUBLIC.rglob("*.html")):
        rel = f.relative_to(ROOT)
        text = f.read_text(encoding="utf-8")
        for url in attr_rx.findall(text):
            if url.startswith(("https://", "http://", "#")):
                if url.startswith("http://"):
                    fail("LINKS", f"{rel}: insecure http:// link `{url}`")
                continue
            checked += 1
            if not resolve_local_url(url):
                fail("LINKS", f"{rel}: broken internal target `{url}`")

    if not any(e.startswith("[LINKS]") for e in errors):
        ok("LINKS", f"All {checked} internal links and assets resolve inside public/")


def gate_5_structured_data_and_cross_index():
    ld_rx = re.compile(r'<script\s+type="application/ld\+json">(.*?)</script>', re.DOTALL)
    ld_count = 0
    for f in sorted(PUBLIC.rglob("*.html")):
        rel = f.relative_to(ROOT)
        text = f.read_text(encoding="utf-8")
        for block in ld_rx.findall(text):
            try:
                data = json.loads(block)
                if "@context" not in data:
                    fail("JSON-LD", f"{rel}: missing @context")
                ld_count += 1
            except json.JSONDecodeError as exc:
                fail("JSON-LD", f"{rel}: invalid JSON-LD: {exc}")

    sitemap_text = (PUBLIC / "sitemap.xml").read_text(encoding="utf-8")
    atom_text = (PUBLIC / "atom.xml").read_text(encoding="utf-8")
    llms_text = (PUBLIC / "llms.txt").read_text(encoding="utf-8")
    home_text = (PUBLIC / "index.html").read_text(encoding="utf-8")

    for name in ("sitemap.xml", "atom.xml"):
        try:
            ET.parse(PUBLIC / name)
        except ET.ParseError as exc:
            fail("XML", f"public/{name}: invalid XML: {exc}")

    notes_dir = PUBLIC / "notes"
    article_count = 0
    if notes_dir.is_dir():
        for note_html in sorted(notes_dir.glob("*/index.html")):
            article_count += 1
            slug = note_html.parent.name
            path_url = f"/notes/{slug}/"
            full_url = f"https://giskardlabs.io/notes/{slug}/"

            if not (note_html.parent / "index.md").is_file():
                fail("INDEX", f"Missing AI Markdown companion: public/notes/{slug}/index.md")
            if path_url not in home_text:
                fail("INDEX", f"Article {path_url} is not linked in public/index.html")
            if full_url not in sitemap_text:
                fail("INDEX", f"Article {full_url} is missing from public/sitemap.xml")
            if full_url not in atom_text:
                fail("INDEX", f"Article {full_url} is missing from public/atom.xml")
            if full_url not in llms_text:
                fail("INDEX", f"Article {full_url} is missing from public/llms.txt")
            if os.environ.get("CI") != "true":
                if not (VERIFICATION_DIR / f"{slug}.md").is_file():
                    fail("PROVENANCE", f"Missing local fact-check ledger: verification/{slug}.md")

    if not any(e.startswith(("[JSON-LD]", "[XML]", "[INDEX]", "[PROVENANCE]")) for e in errors):
        ok("INDEX", f"{ld_count} JSON-LD blocks, sitemap/atom XML, and {article_count} published article(s) fully synced & verified")


def gate_6_code_snippets():
    code_rx = re.compile(r'<pre><code\s+class="language-([a-z0-9_-]+)">(.*?)</code></pre>', re.DOTALL)
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    bash = shutil.which("bash")

    c_checked = 0
    sh_checked = 0
    json_checked = 0

    for f in sorted(PUBLIC.rglob("*.html")):
        rel = f.relative_to(ROOT)
        text = f.read_text(encoding="utf-8")
        for idx, (lang, raw_code) in enumerate(code_rx.findall(text), start=1):
            code = html_lib.unescape(raw_code)
            if lang == "c":
                if not cc:
                    warn("CODE", f"No C compiler found; skipped C snippet #{idx} in {rel}")
                    continue
                with tempfile.TemporaryDirectory() as td:
                    src = Path(td) / "snippet.c"
                    out = Path(td) / "snippet"
                    src.write_text(code, encoding="utf-8")
                    res = subprocess.run(
                        [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(out)],
                        capture_output=True,
                        text=True,
                    )
                    if res.returncode != 0:
                        fail("CODE-C", f"{rel} C snippet #{idx} failed to compile:\n{res.stderr.strip()}")
                    else:
                        c_checked += 1
            elif lang in {"sh", "bash"}:
                if not bash:
                    warn("CODE", f"No bash found; skipped shell snippet #{idx} in {rel}")
                    continue
                res = subprocess.run([bash, "-n"], input=code, capture_output=True, text=True)
                if res.returncode != 0:
                    fail("CODE-SH", f"{rel} shell snippet #{idx} syntax error:\n{res.stderr.strip()}")
                else:
                    sh_checked += 1
            elif lang == "json":
                try:
                    json.loads(code)
                    json_checked += 1
                except json.JSONDecodeError as exc:
                    fail("CODE-JSON", f"{rel} JSON snippet #{idx} invalid: {exc}")

    if not any(e.startswith("[CODE") for e in errors):
        ok("CODE", f"Compiled/checked snippets: {c_checked} C (-std=c11 -Wall -Wextra -Werror), {sh_checked} shell (bash -n), {json_checked} JSON")


def gate_7_visual_standard():
    notes_dir = PUBLIC / "notes"
    diagram_rx = re.compile(r'<div\s+class="diagram-box"[^>]*>.*?<svg\b.*?</svg>.*?</div>', re.DOTALL | re.IGNORECASE)
    ext_img_rx = re.compile(r'<img\b[^>]*src="https?://', re.IGNORECASE)
    total_diagrams = 0
    articles = 0

    if notes_dir.is_dir():
        for note_html in sorted(notes_dir.glob("*/index.html")):
            articles += 1
            rel = note_html.relative_to(ROOT)
            text = note_html.read_text(encoding="utf-8")
            diagrams = diagram_rx.findall(text)
            if not diagrams:
                fail("VISUAL", f"{rel}: published technical article must include at least 1 deterministic inline SVG diagram in .diagram-box")
            else:
                total_diagrams += len(diagrams)
            if ext_img_rx.search(text):
                fail("VISUAL", f"{rel}: external <img> URLs are forbidden (use deterministic local/inline SVG diagrams)")

    if not any(e.startswith("[VISUAL]") for e in errors):
        ok("VISUAL", f"{total_diagrams} deterministic inline SVG diagram(s) verified across {articles} article(s); zero external raster images")


def gate_8_gitignore():
    gi = ROOT / ".gitignore"
    if not gi.is_file():
        fail("GITIGNORE", "Missing .gitignore")
        return
    txt = gi.read_text(encoding="utf-8")
    for req in [
        "PROJECT_BRIEF.md",
        "MASTER_PLAN.md",
        "STRATEGY_HANDOFF.md",
        "VERIFICATION_PROTOCOL.md",
        ".opsec-denylist.txt",
        "verification/",
    ]:
        if req not in txt:
            fail("GITIGNORE", f".gitignore must exclude `{req}`")
    if not any(e.startswith("[GITIGNORE]") for e in errors):
        ok("GITIGNORE", "All internal planning & verification ledgers excluded from public git")


def main():
    if not PUBLIC.is_dir():
        print("FATAL: public/ directory not found", file=sys.stderr)
        return 1

    gate_1_and_2_content_scanners()
    gate_3_csp_and_security()
    gate_4_links()
    gate_5_structured_data_and_cross_index()
    gate_6_code_snippets()
    gate_7_visual_standard()
    gate_8_gitignore()

    print("=== giskardlabs.io Verification Report ===")
    for line in checks_passed:
        print(f"  PASS  {line}")
    for line in warnings:
        print(f"  WARN  {line}")
    for line in errors:
        print(f"  FAIL  {line}")

    if errors:
        print(f"\nRESULT: FAILED ({len(errors)} error(s))")
        return 1
    print(f"\nRESULT: ALL {len(checks_passed)} GATES PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
