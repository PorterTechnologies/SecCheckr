# SecCheckr CLI tests · Copyright (C) 2026 Porter Tech LLC · SPDX-License-Identifier: AGPL-3.0-or-later
"""Runs the crawler and header checks against two throwaway local web servers. No internet needed."""
import datetime as dt
import http.server
import importlib.util
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('seccheckr', ROOT / 'cli' / 'seccheckr.py')
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)


def serve(routes):
    """routes: path -> (status, headers dict, body str). HEAD on '/headonly' answers 405."""
    class H(http.server.BaseHTTPRequestHandler):
        def _answer(self, with_body):
            if self.command == 'HEAD' and self.path == '/headonly':
                self.send_response(405)
                self.end_headers()
                return
            status, headers, body = routes.get(self.path, (404, {}, 'not found'))
            data = body.encode()
            self.send_response(status)
            for k, v in {'Content-Type': 'text/html; charset=utf-8', **headers}.items():
                self.send_header(k, v)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            if with_body:
                self.wfile.write(data)

        def do_GET(self):
            self.seen.append(self.path)
            self._answer(True)

        def do_HEAD(self):
            self.seen.append('HEAD ' + self.path)
            self._answer(False)

        def log_message(self, *a):
            pass

    H.seen = []
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, H.seen


@pytest.fixture(scope='module')
def sites():
    other, other_seen = serve({
        '/ok': (200, {}, 'fine'),
        '/dead': (404, {}, 'gone'),
        '/headonly': (200, {}, 'works with GET'),
        '/blocked': (403, {}, 'no robots'),
    })
    ob = f'http://127.0.0.1:{other.server_port}'
    main, main_seen = serve({
        '/': (200, {'X-Frame-Options': 'SAMEORIGIN', 'Server': 'Apache/2.4.41 (Ubuntu)', 'Referrer-Policy': 'no-referrer'},
              f'<a href="/about">About</a> <a href="/missing">Old</a> <a href="/private/x">P</a>'
              f'<a href="{ob}/ok">ok</a> <a href="{ob}/dead">dead</a> <a href="{ob}/headonly">h</a>'
              f'<a href="{ob}/blocked">b</a> <a href="mailto:a@b.example">mail</a> <a href="#top">top</a>'
              f'<img src="http://cdn.example/x.png"><script src="/app.js"></script>'),
        '/about': (200, {}, '<a href="/hop1">Team</a> <a href="/">Home</a>'),
        '/hop1': (301, {'Location': '/hop2'}, ''),
        '/hop2': (302, {'Location': '/team'}, ''),
        '/team': (200, {}, '<p>team</p>'),
        '/robots.txt': (200, {'Content-Type': 'text/plain'}, 'User-agent: *\nDisallow: /private\n'),
        '/private/x': (200, {}, 'secret'),
    })
    yield f'http://127.0.0.1:{main.server_port}/', main_seen, ob, other_seen
    main.shutdown()
    other.shutdown()


def test_normalize_domain():
    assert sc.normalize_domain('https://WWW.Example.com/x') == 'example.com'
    assert sc.normalize_domain('bücher.de') == 'xn--bcher-kva.de'
    for bad in ['localhost', '10.0.0.1', 'not a domain', '']:
        with pytest.raises(ValueError):
            sc.normalize_domain(bad)


def test_site_key_treats_www_as_same_site():
    assert sc.site_key('https://www.example.com/a') == sc.site_key('http://example.com/') == 'example.com'
    assert sc.site_key('http://127.0.0.1:8080/') == '127.0.0.1:8080'


def test_cert_facts():
    cert = {'notAfter': 'Dec 30 12:00:00 2026 GMT', 'issuer': ((('organizationName', "Let's Encrypt"),),),
            'subjectAltName': (('DNS', 'example.com'), ('DNS', 'www.example.com'))}
    f = sc.cert_facts(cert, now=dt.datetime(2026, 11, 30, tzinfo=dt.timezone.utc))
    assert f == {'not_after': '2026-12-30', 'days_left': 30, 'issuer': "Let's Encrypt",
                 'names': ['example.com', 'www.example.com']}


def test_extract_links_and_resources():
    links, res = sc.extract('<a href="/a#x">a</a><a href="tel:1">t</a><link rel="stylesheet" href="s.css">'
                            '<img src="//cdn.example/i.png"><iframe src="http://v.example/e"></iframe>',
                            'https://example.com/dir/page')
    assert links == ['https://example.com/a']
    assert res == ['https://example.com/dir/s.css', 'https://cdn.example/i.png', 'http://v.example/e']


def test_headers(sites):
    base = sites[0]
    h = sc.check_headers(base)
    assert h['status'] == 200
    assert h['values']['x-frame-options'] == 'SAMEORIGIN'
    assert 'Apache/2.4.41' in h['values']['server']
    assert 'strict-transport-security' not in h['values']


def test_follow_shows_redirect_chain(sites):
    r = sc.follow(sites[0] + 'hop1')
    assert r['status'] == 200 and r['hops'] == 2 and r['final'].endswith('/team')


def test_crawl(sites):
    base, seen, ob, other_seen = sites
    out = sc.crawl(base, max_pages=20, delay=0)
    assert out['pages_crawled'] == 4            # /, /about, /missing, /hop1 (-> /team); /private is robots-blocked
    assert [b['url'] for b in out['broken_internal']] == [base + 'missing']
    assert out['broken_internal'][0]['found_on'] == base
    assert [(b['url'], b['status']) for b in out['broken_outbound']] == [(f'{ob}/dead', 404)]
    assert [c['url'] for c in out['redirect_chains']] == [base + 'hop1']
    assert out['mixed_content'] == []           # http page, so nothing counts as mixed
    assert '/private/x' not in seen, 'robots.txt was ignored'
    assert 'HEAD /headonly' in other_seen and '/headonly' in other_seen, 'no GET fallback after 405'
    assert out['truncated'] is False


def test_crawl_page_limit(sites):
    out = sc.crawl(sites[0], max_pages=1, delay=0)
    assert out['pages_crawled'] == 1 and out['truncated'] is True


def test_mixed_content_on_https_page(monkeypatch):
    page = {'status': 200, 'hops': 0, 'chain': ['https://example.com/'], 'final': 'https://example.com/',
            'body': '<img src="http://cdn.example/a.png"><script src="https://cdn.example/b.js"></script>', 'error': None}
    monkeypatch.setattr(sc, 'follow', lambda url, method='GET', read_body=False: page)
    monkeypatch.setattr(sc, 'request', lambda *a, **k: {'status': 404})
    out = sc.crawl('https://example.com/', max_pages=1, delay=0)
    assert out['mixed_content'] == [{'page': 'https://example.com/', 'url': 'http://cdn.example/a.png'}]
