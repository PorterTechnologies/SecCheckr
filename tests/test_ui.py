# SecCheckr UI tests · Copyright (C) 2026 Porter Tech LLC · SPDX-License-Identifier: AGPL-3.0-or-later
"""Builds the site into a temp folder, serves it from /vibecoded/SecCheckr/ like production, and drives
it in Chromium at phone and desktop sizes with DNS-over-HTTPS answered from a fake zone.

    pip install -r requirements-dev.txt && python -m playwright install chromium
    pytest -q tests/test_ui.py           # CHROME_PATH=/path/to/chrome to use an installed Chrome

Every test also fails on page errors, console errors or warnings, CSP violations, and any request
that leaves the page's origin other than the (faked) resolver.
"""
import functools
import http.server
import json
import os
import re
import subprocess
import sys
import threading
import urllib.parse
from pathlib import Path

import pytest

playwright = pytest.importorskip('playwright.sync_api')

ROOT = Path(__file__).resolve().parents[1]
SUBPATH = 'vibecoded/SecCheckr'
VIEWPORTS = {'phone': (390, 844), 'desktop': (1280, 900)}
TYPES = {1: 'A', 2: 'NS', 5: 'CNAME', 15: 'MX', 16: 'TXT', 28: 'AAAA', 43: 'DS', 257: 'CAA'}

ZONE = {
    'good.example NS': ['ns1.wordpress.com.', 'ns2.wordpress.com.'],
    'good.example A': ['192.0.2.10'],
    'good.example MX': ['0 good-example.mail.protection.outlook.com.'],
    'good.example TXT': ['"v=spf1 include:spf.protection.outlook.com -all"'],
    'spf.protection.outlook.com TXT': ['"v=spf1 ip4:40.92.0.0/15 -all"'],
    '_dmarc.good.example TXT': ['"v=DMARC1; p=reject; rua=mailto:dmarc@good.example"'],
    'selector1._domainkey.good.example TXT': ['"v=DKIM1; k=rsa; p=MIGfMA0GCSq"'],
    '_mta-sts.good.example TXT': ['"v=STSv1; id=1"'],
    '_smtp._tls.good.example TXT': ['"v=TLSRPTv1; rua=mailto:t@good.example"'],
    'good.example DS': ['2371 13 2 ABCDEF'],
    'good.example CAA': ['0 issue "letsencrypt.org"'],
    'bare.example NS': ['ns51.domaincontrol.com.', 'ns52.domaincontrol.com.'],
    'bare.example A': ['192.0.2.20'],
    'bare.example MX': ['1 aspmx.l.google.com.'],
    'bare.example TXT': ['"v=spf1 <b>bold</b> -all"'],
}
NX = {'nope.example'}

WATCH_CSP = """
window.__csp = [];
document.addEventListener('securitypolicyviolation',
  e => window.__csp.push(e.violatedDirective + ' ' + (e.blockedURI || 'inline')));
"""


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, '.html': 'text/html; charset=utf-8'}

    def log_message(self, *args):
        pass


@pytest.fixture(scope='session')
def webroot(tmp_path_factory):
    root = tmp_path_factory.mktemp('webroot')
    subprocess.run([sys.executable, str(ROOT / 'build.py'), '--out', str(root / SUBPATH)],
                   check=True, capture_output=True, text=True)
    return root


@pytest.fixture(scope='session')
def base_url(webroot):
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(QuietHandler, directory=str(webroot)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f'http://127.0.0.1:{server.server_port}/{SUBPATH}/'
    server.shutdown()


@pytest.fixture(scope='session')
def browser():
    with playwright.sync_playwright() as p:
        args = ['--no-sandbox'] if hasattr(os, 'geteuid') and os.geteuid() == 0 else []
        b = p.chromium.launch(executable_path=os.environ.get('CHROME_PATH') or None, args=args)
        yield b
        b.close()


def doh(route):
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(route.request.url).query)
    name, t = q['name'][0].lower(), int(q['type'][0])
    tname = TYPES[t]
    status = 3 if name in NX else 0
    answers = [{'name': name + '.', 'type': t, 'TTL': 300, 'data': d} for d in ZONE.get(f'{name} {tname}', [])]
    body = {'Status': status, 'AD': name.endswith('good.example'), 'Answer': answers}
    route.fulfill(status=200, content_type='application/dns-json', body=json.dumps(body),
                  headers={'Access-Control-Allow-Origin': '*'})


class Watched:
    def __init__(self, browser, size, origin, resolver=doh):
        w, h = VIEWPORTS[size]
        self.ctx = browser.new_context(viewport={'width': w, 'height': h})
        self.page = self.ctx.new_page()
        self.problems, self.external = [], []
        self.page.add_init_script(WATCH_CSP)
        self.page.on('pageerror', lambda e: self.problems.append(f'pageerror: {e}'))
        self.page.on('console', lambda m: self.problems.append(f'console.{m.type}: {m.text}')
                     if m.type in ('error', 'warning') else None)

        def gate(route):
            url = route.request.url
            if url.startswith(origin) or url.startswith('data:'):
                route.continue_()
            else:
                self.external.append(url)
                route.abort()
        self.page.route('**/*', gate)
        for host in ('https://cloudflare-dns.com/**', 'https://dns.google/**'):
            self.page.route(host, resolver)   # registered after the gate, so these win

    def assert_clean(self, allow_console=()):
        csp = self.page.evaluate('window.__csp')
        problems = [p for p in self.problems if not any(a in p for a in allow_console)]
        assert not problems, problems
        assert not csp, f'CSP violations: {csp}'
        assert not self.external, f'requests left the origin: {self.external}'


@pytest.fixture(params=list(VIEWPORTS))
def watched(request, browser, base_url):
    origin = re.match(r'https?://[^/]+', base_url).group(0)
    w = Watched(browser, request.param, origin)
    w.base = base_url
    yield w
    w.ctx.close()


def report_ready(page):
    page.wait_for_selector('#report:not([hidden])')
    page.wait_for_selector('#busy[hidden]', state='attached')


def test_page_has_csp_and_files(webroot):
    html = (webroot / SUBPATH / 'index.html').read_text(encoding='utf-8')
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html).group(1)
    assert "default-src 'none'" in csp and "script-src 'sha256-" in csp
    assert 'connect-src https://cloudflare-dns.com https://dns.google;' in csp
    for f in ('LICENSE', 'seccheckr.py'):
        assert (webroot / SUBPATH / f).is_file(), f


def test_shared_link_grades_a_good_domain(watched):
    page = watched.page
    page.goto(watched.base + '#d=good.example')
    report_ready(page)
    assert page.text_content('#letter') == 'A'
    assert page.text_content('#verdict') == 'good.example'
    assert 'DNS at WordPress.com' in page.text_content('#hosts')
    assert 'email at Microsoft 365' in page.text_content('#hosts')
    assert page.locator('.f.fail').count() == 0
    assert page.locator('[data-id="web.pending"]').count() == 1
    watched.assert_clean()


def test_form_grades_a_bare_domain_with_fixes(watched):
    page = watched.page
    page.goto(watched.base)
    page.fill('#domain', 'https://www.bare.example/contact')
    page.click('#go')
    report_ready(page)
    assert page.text_content('#letter') == 'F'
    assert page.evaluate('location.hash') == '#d=bare.example'
    dmarc = page.locator('[data-id="dmarc.missing"]')
    assert dmarc.get_attribute('open') is not None, 'fails open their fix by default'
    assert 'v=DMARC1; p=none; rua=mailto:dmarc-reports@bare.example' in dmarc.text_content()
    assert 'GoDaddy' in dmarc.text_content()
    assert 'Google Admin console' in page.locator('[data-id="dkim.missing"]').text_content()
    # DNS text is shown as text, never parsed as HTML.
    assert '<b>bold</b>' in page.locator('[data-id="spf.errors"]').text_content()
    assert page.locator('#areas b').count() == 0
    assert page.text_content('#first h3') == 'Fix these first'
    assert page.locator('#first li').count() == 2
    watched.assert_clean()


def test_report_file_adds_website_checks(watched, tmp_path):
    page = watched.page
    page.goto(watched.base + '#d=good.example')
    report_ready(page)
    report = {
        'tool': 'SecCheckr CLI', 'version': '1.0.0', 'domain': 'good.example', 'scanned_at': '2026-11-30T05:00:00+00:00',
        'tls': {'host': 'good.example', 'handshake': True, 'error': None, 'days_left': 5, 'not_after': '2026-12-05', 'issuer': 'R11'},
        'http': {'redirects_to_https': True, 'chain': ['http://good.example/', 'https://good.example/']},
        'headers': {'url': 'https://good.example/', 'status': 200, 'values': {'strict-transport-security': 'max-age=31536000'}},
        'links': {'pages_crawled': 3, 'links_checked': 9, 'truncated': False, 'broken_internal': [],
                  'broken_outbound': [{'url': 'https://gone.example/', 'status': 404, 'found_on': 'https://good.example/'}],
                  'mixed_content': [], 'redirect_chains': []},
    }
    f = tmp_path / 'seccheckr-good.example.json'
    f.write_text(json.dumps(report))
    page.set_input_files('#file', str(f))
    page.wait_for_selector('[data-id="tls.expiring"]')
    assert page.text_content('#kicker') == 'Full grade: email, DNS and website'
    assert page.locator('[data-id="web.pending"]').count() == 0
    assert 'gone.example' in page.locator('[data-id="links.outbound"]').text_content()
    assert page.text_content('#letter') in ('B', 'C')
    bad = tmp_path / 'bad.json'
    bad.write_text('{"tool": "something else"}')
    page.set_input_files('#file', str(bad))
    page.wait_for_selector('#fileErr:not([hidden])')
    assert "isn't a SecCheckr scan report" in page.text_content('#fileErr')
    watched.assert_clean()


def test_bad_input_and_missing_domain(watched):
    page = watched.page
    page.goto(watched.base)
    page.fill('#domain', 'not a domain')
    page.click('#go')
    assert "doesn't look like a domain" in page.text_content('#err')
    page.fill('#domain', 'nope.example')
    page.click('#go')
    page.wait_for_function("document.querySelector('#err').textContent.includes(\"doesn't exist\")")
    assert page.locator('#report').is_hidden()
    watched.assert_clean()


def test_resolvers_unreachable(browser, base_url):
    origin = re.match(r'https?://[^/]+', base_url).group(0)
    w = Watched(browser, 'desktop', origin, resolver=lambda route: route.abort())
    try:
        w.page.goto(base_url + '#d=good.example')
        w.page.wait_for_selector('#err:not([hidden])')
        assert "Couldn't reach the public DNS resolvers" in w.page.text_content('#err')
        # Failed fetches log console errors in Chromium; those are expected here.
        w.assert_clean(allow_console=('Failed to load resource', 'net::ERR_FAILED'))
    finally:
        w.ctx.close()
