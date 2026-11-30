#!/usr/bin/env python3
# SecCheckr CLI · Copyright (C) 2026 Porter Tech LLC · SPDX-License-Identifier: AGPL-3.0-or-later
"""Website half of SecCheckr: certificate, HTTPS redirect, security headers and a polite link crawl.

    python seccheckr.py example.com                  # writes seccheckr-example.com-YYYYMMDD.json
    python seccheckr.py example.com --max-pages 50 --out report.json
    python seccheckr.py example.com --no-crawl       # certificate, redirect and headers only

Open the JSON file on https://portertech.llc/vibecoded/SecCheckr/ to grade it alongside the
email and DNS checks. Standard library only; Python 3.10+. Only scan sites you own or manage.

The crawl stays on the site's own host (www and the bare domain count as one), obeys robots.txt,
waits between requests, and checks each outbound link once with a HEAD request.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import urllib.robotparser
from html.parser import HTMLParser

VERSION = '1.0.0'
TOOL = 'SecCheckr CLI'
USER_AGENT = f'SecCheckr/{VERSION} (+https://portertech.llc/vibecoded/SecCheckr/)'
TIMEOUT = 10
MAX_BODY = 2 * 1024 * 1024
MAX_HOPS = 8
# Statuses many sites send to any robot; they say nothing about whether the link works.
BOT_BLOCK = {401, 403, 429, 999}
HEADERS = ['strict-transport-security', 'content-security-policy', 'x-frame-options',
           'x-content-type-options', 'referrer-policy', 'permissions-policy', 'server', 'x-powered-by']
DOMAIN_RE = re.compile(r'^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$')


def normalize_domain(raw: str) -> str:
    s = raw.strip()
    if '://' not in s:
        s = 'http://' + s
    host = (urllib.parse.urlsplit(s).hostname or '').rstrip('.').lower()
    try:
        host = host.encode('idna').decode('ascii')
    except UnicodeError:
        pass
    if host.startswith('www.'):
        host = host[4:]
    if not DOMAIN_RE.match(host):
        raise ValueError(f'{raw!r} does not look like a domain, e.g. example.com')
    return host


# ---------------------------------------------------------------- certificate

def check_tls(host: str, port: int = 443, timeout: float = TIMEOUT) -> dict:
    """Connect with normal browser-style verification and report the certificate's dates."""
    out = {'host': host, 'handshake': False, 'error': None}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                out['handshake'] = True
                out['tls_version'] = tls.version()
    except ssl.SSLCertVerificationError as e:
        out['handshake'] = True          # TLS works, but browsers won't trust it
        out['error'] = e.verify_message or str(e)
        return out
    except (ssl.SSLError, OSError) as e:
        out['error'] = str(e) or e.__class__.__name__
        return out
    return {**out, **cert_facts(cert)}


def cert_facts(cert: dict, now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    not_after = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert['notAfter']), dt.timezone.utc)
    issuer = dict(x[0] for x in cert.get('issuer', ()))
    return {
        'not_after': not_after.date().isoformat(),
        'days_left': (not_after - now).days,
        'issuer': issuer.get('organizationName') or issuer.get('commonName'),
        'names': [v for k, v in cert.get('subjectAltName', ()) if k == 'DNS'][:20],
    }


# ---------------------------------------------------------------- HTTP

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def request(url: str, method: str = 'GET', read_body: bool = False, timeout: float = TIMEOUT) -> dict:
    """One request, no redirects followed. Returns status, headers, Location and maybe the body."""
    req = urllib.request.Request(url, method=method, headers={'User-Agent': USER_AGENT, 'Accept': '*/*'})
    try:
        resp = _opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        resp = e
    except (urllib.error.URLError, OSError, ValueError) as e:
        reason = getattr(e, 'reason', e)
        return {'url': url, 'status': None, 'error': str(reason) or e.__class__.__name__}
    with resp:
        headers = resp.headers
        out = {'url': url, 'status': resp.status if hasattr(resp, 'status') else resp.code,
               'headers': headers, 'location': headers.get('Location'), 'error': None}
        ctype = headers.get('Content-Type', '')
        if read_body and 'html' in ctype.lower():
            raw = resp.read(MAX_BODY)
            charset = headers.get_content_charset() or 'utf-8'
            out['body'] = raw.decode(charset, errors='replace')
        out['content_type'] = ctype
    return out


def follow(url: str, method: str = 'GET', read_body: bool = False) -> dict:
    """Follow redirects by hand so the chain is visible. Adds 'chain' and 'hops'."""
    chain = [url]
    for _ in range(MAX_HOPS):
        r = request(url, method, read_body=read_body)
        if r['status'] in (301, 302, 303, 307, 308) and r.get('location'):
            url = urllib.parse.urljoin(url, r['location'])
            chain.append(url)
            continue
        r['chain'], r['hops'], r['final'] = chain, len(chain) - 1, url
        return r
    return {'url': chain[0], 'status': None, 'error': 'too many redirects', 'chain': chain,
            'hops': len(chain) - 1, 'final': url}


def check_http_redirect(domain: str) -> dict:
    r = follow(f'http://{domain}/', 'GET')
    if r['status'] is None and r['hops'] == 0:
        return {'redirects_to_https': None, 'chain': r['chain'], 'error': r['error']}
    return {'redirects_to_https': r['final'].startswith('https://'), 'chain': r['chain'], 'error': r.get('error')}


def check_headers(url: str) -> dict:
    r = follow(url, 'GET')
    if r['status'] is None:
        return {'url': url, 'status': None, 'error': r['error'], 'values': None}
    hdrs = r['headers']
    values = {}
    for name in HEADERS:
        got = hdrs.get_all(name)
        if got:
            values[name] = ', '.join(got)
    return {'url': r['final'], 'status': r['status'], 'error': None, 'values': values}


# ---------------------------------------------------------------- crawl

class _Links(HTMLParser):
    RESOURCE_ATTRS = {'img': 'src', 'script': 'src', 'iframe': 'src', 'source': 'src',
                      'video': 'src', 'audio': 'src', 'embed': 'src'}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.resources = [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'a' and a.get('href'):
            self.links.append(a['href'])
        elif tag == 'link' and a.get('href') and re.search(r'stylesheet|icon|preload', a.get('rel') or '', re.I):
            self.resources.append(a['href'])
        elif tag in self.RESOURCE_ATTRS and a.get(self.RESOURCE_ATTRS[tag]):
            self.resources.append(a[self.RESOURCE_ATTRS[tag]])


def extract(html: str, base: str) -> tuple[list[str], list[str]]:
    p = _Links()
    try:
        p.feed(html)
    except Exception:          # a broken page still yields what was parsed so far
        pass
    return [u for u in (clean_url(x, base) for x in p.links) if u], \
           [u for u in (clean_url(x, base) for x in p.resources) if u]


def clean_url(href: str, base: str) -> str | None:
    href = href.strip()
    if not href or re.match(r'^(mailto|tel|javascript|data|sms|fax|about):', href, re.I) or href.startswith('#'):
        return None
    url = urllib.parse.urljoin(base, href)
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        return None
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc.lower(), parts.path or '/', parts.query, ''))


def site_key(url: str) -> str:
    """host:port with www. dropped, so www and the bare domain count as the same site."""
    p = urllib.parse.urlsplit(url)
    host = (p.hostname or '').lower()
    host = host[4:] if host.startswith('www.') else host
    return f'{host}:{p.port}' if p.port else host


def crawl(start: str, max_pages: int = 150, max_outbound: int = 300, delay: float = 0.3,
          workers: int = 8, log=lambda *_: None) -> dict:
    home = follow(start, 'GET')
    root = home.get('final') or start
    site = site_key(root)
    robots = urllib.robotparser.RobotFileParser()
    try:
        r = request(urllib.parse.urljoin(root, '/robots.txt'), read_body=False)
        if r['status'] == 200:
            robots_txt = urllib.request.urlopen(
                urllib.request.Request(urllib.parse.urljoin(root, '/robots.txt'), headers={'User-Agent': USER_AGENT}),
                timeout=TIMEOUT).read(512 * 1024).decode('utf-8', 'replace')
            robots.parse(robots_txt.splitlines())
        else:
            robots.parse([])
    except Exception:
        robots.parse([])

    queue, seen, found_on = [root], {root}, {}
    outbound: dict[str, str] = {}
    broken_internal, mixed, chains = [], [], []
    pages = 0
    truncated = False
    while queue:
        url = queue.pop(0)
        if pages >= max_pages:
            truncated = True
            break
        if not robots.can_fetch(USER_AGENT, url):
            continue
        if pages:
            time.sleep(delay)
        r = follow(url, 'GET', read_body=True)
        pages += 1
        log(f'  [{pages}/{max_pages}] {r["status"] or "ERR"} {url}')
        status = r['status']
        if status is None or status >= 400:
            broken_internal.append({'url': url, 'status': status or r.get('error'), 'found_on': found_on.get(url)})
            continue
        if r['hops'] >= 2:
            chains.append({'url': url, 'hops': r['hops'], 'found_on': found_on.get(url)})
        body = r.get('body')
        if not body or site_key(r['final']) != site:
            continue
        links, resources = extract(body, r['final'])
        if r['final'].startswith('https://'):
            for res in resources:
                if res.startswith('http://'):
                    mixed.append({'page': r['final'], 'url': res})
        for link in links:
            if site_key(link) == site:
                if link not in seen:
                    seen.add(link)
                    found_on[link] = r['final']
                    queue.append(link)
            elif link not in outbound:
                outbound[link] = r['final']
    if queue:
        truncated = True

    broken_outbound = []
    targets = list(outbound.items())[:max_outbound]

    def probe(item):
        link, page = item
        r = follow(link, 'HEAD')
        if r['status'] in (405, 501) or r['status'] is None or r['status'] in BOT_BLOCK:
            r = follow(link, 'GET')
        return link, page, r

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for link, page, r in pool.map(probe, targets):
            s = r['status']
            if s is None or (s >= 400 and s not in BOT_BLOCK):
                broken_outbound.append({'url': link, 'status': s or r.get('error'), 'found_on': page})
            elif r['hops'] >= 2:
                chains.append({'url': link, 'hops': r['hops'], 'found_on': page})

    return {
        'start': root, 'pages_crawled': pages, 'links_checked': len(seen) + len(targets),
        'truncated': truncated or len(outbound) > max_outbound,
        'broken_internal': broken_internal, 'broken_outbound': broken_outbound,
        'mixed_content': mixed[:500], 'redirect_chains': chains[:500],
    }


# ---------------------------------------------------------------- main

def scan(domain: str, do_crawl: bool = True, max_pages: int = 150, max_outbound: int = 300,
         delay: float = 0.3, log=print) -> dict:
    log(f'SecCheckr {VERSION}: scanning {domain}')
    tls = check_tls(domain)
    if not tls['handshake']:
        www = check_tls('www.' + domain)
        if www['handshake']:
            tls = www
    log(f'  certificate: {tls.get("error") or str(tls.get("days_left")) + " days left"}')
    http = check_http_redirect(domain)
    log(f'  http -> https: {http["redirects_to_https"]}')
    headers = check_headers(f'https://{tls["host"]}/') if tls['handshake'] else None
    if headers:
        log(f'  headers: {", ".join(headers["values"] or {}) or "none of note"}')
    links = None
    if do_crawl:
        base = f'https://{tls["host"]}/' if tls['handshake'] and not tls['error'] else f'http://{domain}/'
        log(f'  crawling up to {max_pages} pages from {base}')
        links = crawl(base, max_pages=max_pages, max_outbound=max_outbound, delay=delay, log=log)
        log(f'  links: {len(links["broken_internal"])} broken internal, {len(links["broken_outbound"])} broken outbound, '
            f'{len(links["mixed_content"])} insecure files')
    return {
        'tool': TOOL, 'version': VERSION,
        'scanned_at': dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds'),
        'domain': domain, 'tls': tls, 'http': http, 'headers': headers, 'links': links,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0], epilog='Only scan sites you own or manage.')
    ap.add_argument('domain', help='the domain to scan, e.g. example.com')
    ap.add_argument('--out', help='report file (default seccheckr-DOMAIN-YYYYMMDD.json)')
    ap.add_argument('--max-pages', type=int, default=150, help='pages to crawl on the site (default 150)')
    ap.add_argument('--max-outbound', type=int, default=300, help='outbound links to check (default 300)')
    ap.add_argument('--delay', type=float, default=0.3, help='seconds between page requests (default 0.3)')
    ap.add_argument('--no-crawl', action='store_true', help='skip the link crawl')
    args = ap.parse_args(argv)
    try:
        domain = normalize_domain(args.domain)
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    report = scan(domain, not args.no_crawl, max(1, args.max_pages), max(0, args.max_outbound), max(0.0, args.delay))
    out = args.out or f'seccheckr-{domain}-{dt.date.today():%Y%m%d}.json'
    with open(out, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2)
    print(f'Saved {out}. Open it on https://portertech.llc/vibecoded/SecCheckr/ to see the graded report.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
