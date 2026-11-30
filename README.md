# SecCheckr

A free, plain-English security check for a small business's email and website.

**Live:** https://portertech.llc/vibecoded/SecCheckr/

Type a domain and get one report, graded A to F, with the fix for each problem written for the business's own DNS and email host. Tools like MXToolbox, SSL Labs, Internet.nl and Screaming Frog each cover one slice in expert language; SecCheckr puts the slices a small-business owner actually needs on one page.

## What it checks

**In the browser (instant, nothing to install):**

- **Email:** SPF (one record, a sensible `all`, the 10-lookup limit followed through every include, and whether it lists the detected mail provider), DMARC (policy, `pct`, reports, subdomain policy), DKIM on common selectors (Microsoft 365, Google Workspace and others), MTA-STS and TLS reporting, null MX for domains that don't use mail.
- **DNS:** nameserver count and host, DNSSEC (signed, validating, or broken), CAA.
- **Fixes:** exact record to add plus click-by-click steps for WordPress.com, GoDaddy, Cloudflare, Route 53, Azure DNS and Namecheap, and DKIM steps for Microsoft 365 and Google Workspace.
- **Shareable link:** `…/SecCheckr/#d=example.com` re-runs the check for anyone who opens it. Nothing is stored.

**With the CLI (`seccheckr.py`, run on your own machine):**

- **Certificate:** trusted or not, days to expiry, issuer.
- **HTTPS:** whether `http://` redirects to `https://`.
- **Headers:** HSTS, Content-Security-Policy, framing protection, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, server version leaks.
- **Links:** a polite crawl (robots.txt honoured, 150 pages by default) for broken internal and outbound links, insecure `http://` files on `https://` pages, and redirect chains.

The CLI writes a JSON report. Opening it on the page adds the website results to the grade.

## Why the split

A web page can't read another site's certificate or response headers, and can't fetch its pages (the browser's same-origin rules block it). DNS is different: Cloudflare and Google both run public DNS-over-HTTPS resolvers that answer browser requests, so every email and DNS check runs right in the visitor's browser.

The website checks need a server or a local program. SecCheckr v1 uses a local program because a public scanning endpoint is a free proxy for anyone who wants to hit someone else's site; it would need private-address blocking, page caps and per-IP rate limits before it went live. The CLI is also the tool for scanning managed clients' domains on a schedule.

## Privacy

No accounts, no analytics, no cookies. The page sends DNS questions about the domain you type to Cloudflare's public resolver (Google's if Cloudflare doesn't answer), the same questions any mail server asks. A CLI report you open is read in your browser and never uploaded.

The page's Content-Security-Policy allows only its own script (pinned by SHA-256) and those two resolvers. The browser enforces that, so it isn't just a promise in a README.

## Run the CLI

Python 3.10 or newer, standard library only.

```
python seccheckr.py example.com                    # writes seccheckr-example.com-YYYYMMDD.json
python seccheckr.py example.com --max-pages 50
python seccheckr.py example.com --no-crawl         # certificate, redirect and headers only
```

Only scan sites you own or manage.

## Build and test

```
python build.py                                     # dist/: index.html, LICENSE, seccheckr.py
node --test tests/engine.test.mjs                   # checks and grading, against a fake DNS zone
pip install -r requirements-dev.txt
python -m playwright install chromium
pytest -q                                           # CLI against local test servers; UI in Chromium
```

The UI tests serve the build from `/vibecoded/SecCheckr/` at phone and desktop sizes, with DNS answers faked so they run offline. A test fails on any page error, console error, CSP violation or request that leaves the page's origin.

## Layout

```
src/index.html        page markup (template with build placeholders)
src/styles.css
src/js/00-05_*.js     the engine: DNS over HTTPS, checks, host detection, CLI report grading, score
src/js/06-07_*.js     the page
cli/seccheckr.py      website scanner; also served next to the page for download
build.py
tests/
.github/workflows/publish.yml
```

## How it deploys

Each push to `main` runs [publish.yml](.github/workflows/publish.yml): build, test, then commit `dist/` to the `site` branch. WordPress.com GitHub Deployments watches `site` and copies it to `/vibecoded/SecCheckr` on portertech.llc. A change that fails the tests never reaches the site.

## Grading

The score starts at 100 and each finding takes off points: 20 for no DMARC, 15 for no SPF or an SPF that allows everyone, 25 for an expired or untrusted certificate, down to 1 or 2 for nice-to-haves like TLS reporting or CAA. 90+ is an A, 80+ a B, 70+ a C, 60+ a D. The penalties live in `src/js/03_checks.js` and `src/js/04_web.js`. A grade is a guide, not an audit.

## License

Copyright (C) 2026 Porter Tech LLC.

SecCheckr is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE).
