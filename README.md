<h1 align="center">🦉 ODirHunt</h1>

<p align="center"><b>Web Inventory Crawler & Advanced Recon Suite</b><br/>
Crawl · fingerprint · JS endpoints · WAF · forms · secrets · param mining · export</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-requests%20%2B%20beautifulsoup4-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODirHunt/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Crawl only targets you own or are explicitly permitted to test. A built-in SSRF guard refuses private, link-local and metadata hosts unless you opt in. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **ODirHunt is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

ODirHunt is a multi-threaded web crawler and recon suite. It maps a site's
surface — following links, sitemaps and robots.txt — while fingerprinting
server technology and WAF/CDN, analysing security headers, detecting forms,
extracting API endpoints from JavaScript, hunting leaked secrets/API keys,
mining query and form parameters, and inspecting TLS certificates and DNS. It
streams live stats as it runs and exports to JSONL / CSV / TXT / JSON and a
standalone interactive HTML report.

---

## 💭 Why I built this

Early web recon usually means stitching together a crawler, a tech
fingerprinter, a WAF prober, a JS endpoint grabber and a secret scanner — each
its own tool, each its own output. I wanted a single offline-friendly suite that
does the whole inventory pass in one run, is safe by default (SSRF guard,
robots-aware), and produces a report I can actually hand over. That's ODirHunt.

---

## ✨ Features

- **Multi-threaded crawler** — depth/page limits, same-origin scoping, include/exclude regex, live stats
- **Discovery** — sitemap.xml (+ index recursion) and robots.txt parsing
- **Fingerprinting** — 80+ technology signatures, 15+ WAF/CDN signatures, security-header analysis
- **Forms & comments** detection, **JS endpoint hunter** (fetch & regex-mine `.js` files)
- **Secret hunter** (API keys, tokens, private keys — redacted) and **parameter miner**
- **SSL/TLS inspector** (cert, cipher, SANs, expiry) and **DNS recon** (A/AAAA/PTR)
- **SSRF guard** blocking private/link-local/metadata hosts (opt-out with `--allow-private`)
- **Offline sandbox** self-test (no network) and a **last-report** viewer
- **Exports** — JSONL / CSV / TXT / JSON / standalone interactive HTML
- Interactive menu **+** non-interactive CLI

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+, [requests](https://pypi.org/project/requests/) and [beautifulsoup4](https://pypi.org/project/beautifulsoup4/)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `ODirHunt` from the
[v1.0 release](https://github.com/owlsecx/ODirHunt/releases/tag/v1.0):

```bash
chmod +x ODirHunt
./ODirHunt --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/ODirHunt.git
cd ODirHunt
python3 -m odirhunt --help        # run in place
pip install .                  # or install the `ODirHunt` command
```

---

## 🚀 Usage

```bash
ODirHunt                                        # interactive menu
ODirHunt -t https://example.com                 # crawl (depth 2, 2000 pages)
ODirHunt -t https://example.com -d 3 --js-hunt  # deeper, with JS endpoint hunt
ODirHunt -t https://example.com --waf --threads 40
ODirHunt -t https://example.com --no-tls --no-robots -o ./out
ODirHunt -t https://example.com --codes 200,301,403 --quiet
ODirHunt --sandbox                              # offline self-test (no network)
ODirHunt --version            # print version and exit
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`odirhunt/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
ODirHunt.desktop
odirhunt/
odirhunt/__init__.py
odirhunt/__main__.py
odirhunt/banner.py
odirhunt/cli_mode.py
odirhunt/colour_engine.py
odirhunt/config.py
odirhunt/crawl_modules.py
odirhunt/crawl_runner.py
odirhunt/crawler.py
odirhunt/dns_recon.py
odirhunt/entry_point.py
odirhunt/export_suite.py
odirhunt/finding_model.py
odirhunt/help_text.py
odirhunt/html_parsing.py
odirhunt/identity_constants.py
odirhunt/js_hunter.py
odirhunt/live_stats.py
odirhunt/logging_setup.py
odirhunt/main_menu.py
odirhunt/optional_deps.py
odirhunt/print_helpers.py
odirhunt/prompt_helpers.py
odirhunt/recon_guards.py
odirhunt/recon_modules.py
odirhunt/report_modules.py
odirhunt/robots_guard.py
odirhunt/sandbox.py
odirhunt/security_headers.py
odirhunt/session_factory.py
odirhunt/session_state.py
odirhunt/sitemap.py
odirhunt/ssl_inspector.py
odirhunt/tech_fingerprint.py
odirhunt/url_utils.py
odirhunt/user_agents.py
odirhunt/waf_detector.py
```

---

## 🔍 Transparency

ODirHunt is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses the Python standard library plus requests and beautifulsoup4.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/ODirHunt/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

ODirHunt is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
