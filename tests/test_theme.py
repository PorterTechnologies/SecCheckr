# SecCheckr theme tests · Copyright (C) 2026 Porter Tech LLC · SPDX-License-Identifier: AGPL-3.0-or-later
"""The Porter Tech theme: dark/light follows the system until the visitor presses the toggle in the
black-and-gold brand bar, the choice is saved (shared by every app under /vibecoded/), and the bar
links back to the app directory. Builds the site, serves it like production and drives Chromium.

    SHOTS_DIR=shots pytest -q tests/test_theme.py    # also save light and dark screenshots
"""
import functools
import http.server
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
SUBPATH = 'vibecoded/SecCheckr'
READY = '#form'          # an element that exists once the app has drawn itself
VIEWPORTS = {'phone': (390, 844), 'desktop': (1280, 900)}
DARK_BG, LIGHT_BG = 'rgb(11, 13, 11)', 'rgb(245, 243, 236)'   # --pt-bg in each theme
BAR_BG = 'rgb(14, 14, 14)'                                     # --pt-black, both themes

WATCH_CSP = """
window.__csp = [];
document.addEventListener('securitypolicyviolation',
  e => window.__csp.push(e.violatedDirective + ' ' + (e.blockedURI || 'inline')));
"""


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map,
                      '.html': 'text/html; charset=utf-8'}

    def log_message(self, *args):
        pass


@pytest.fixture(scope='module')
def site_url(tmp_path_factory):
    webroot = tmp_path_factory.mktemp('theme-webroot')
    subprocess.run([sys.executable, str(ROOT / 'build.py'), '--out', str(webroot / SUBPATH)], check=True, capture_output=True, text=True)
    server = http.server.ThreadingHTTPServer(
        ('127.0.0.1', 0), functools.partial(QuietHandler, directory=str(webroot)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f'http://127.0.0.1:{server.server_port}/{SUBPATH}/'
    server.shutdown()


@pytest.fixture(scope='module')
def chromium():
    with sync_playwright() as p:
        args = ['--no-sandbox'] if hasattr(os, 'geteuid') and os.geteuid() == 0 else []
        b = p.chromium.launch(executable_path=os.environ.get('CHROME_PATH') or None, args=args)
        yield b
        b.close()


@pytest.fixture(params=list(VIEWPORTS))
def size(request):
    return request.param


@pytest.fixture
def open_app(chromium, site_url, size):
    """open_app(scheme) -> page in a fresh browser profile whose system prefers `scheme`."""
    ctxs, problems = [], []
    origin = re.match(r'https?://[^/]+', site_url).group(0)

    def _open(scheme='dark'):
        w, h = VIEWPORTS[size]
        ctx = chromium.new_context(viewport={'width': w, 'height': h}, color_scheme=scheme)
        ctxs.append(ctx)
        # Nothing leaves the page's origin in these tests (map tiles and APIs are stubbed out).
        ctx.route('**/*', lambda r: r.continue_() if r.request.url.startswith((origin, 'data:'))
                  else r.fulfill(status=204, body=''))
        page = ctx.new_page()
        page.add_init_script(WATCH_CSP)
        page.on('pageerror', lambda e: problems.append(f'pageerror: {e}'))
        page.goto(site_url)
        page.wait_for_selector(READY, state='attached')
        return page

    yield _open
    for ctx in ctxs:
        for pg in ctx.pages:
            problems.extend('csp: ' + v for v in pg.evaluate('window.__csp || []'))
        ctx.close()
    assert not problems, problems


def page_bg(page):
    return page.evaluate("getComputedStyle(document.body).backgroundColor")


def bar_bg(page):
    return page.evaluate("getComputedStyle(document.querySelector('.pt-bar')).backgroundColor")


def settle(page):
    page.wait_for_timeout(350)   # the toggle's colour transition is 0.2 s


def shot(page, theme, size):
    d = os.environ.get('SHOTS_DIR')
    if d:
        Path(d).mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(Path(d) / f'seccheckr-{theme}-{size}.png'))


def test_follows_the_system_setting_until_toggled(open_app):
    dark = open_app('dark')
    assert page_bg(dark) == DARK_BG
    assert dark.get_attribute('[data-pt-toggle]', 'aria-label') == 'Switch to light theme'
    light = open_app('light')
    assert page_bg(light) == LIGHT_BG
    assert light.evaluate("document.documentElement.hasAttribute('data-theme')") is False
    assert light.get_attribute('[data-pt-toggle]', 'aria-label') == 'Switch to dark theme'


def test_toggle_switches_saves_and_survives_reload(open_app, size):
    page = open_app('dark')
    shot(page, 'dark', size)
    page.click('[data-pt-toggle]')
    settle(page)
    assert page.evaluate("document.documentElement.dataset.theme") == 'light'
    assert page_bg(page) == LIGHT_BG
    assert page.evaluate("localStorage.getItem('pt-theme')") == 'light'
    assert page.get_attribute('[data-pt-toggle]', 'aria-label') == 'Switch to dark theme'
    shot(page, 'light', size)
    page.reload()
    page.wait_for_selector(READY, state='attached')
    assert page_bg(page) == LIGHT_BG, 'the saved choice must survive a reload'
    page.click('[data-pt-toggle]')
    settle(page)
    assert page_bg(page) == DARK_BG
    assert page.evaluate("localStorage.getItem('pt-theme')") == 'dark'


def test_saved_choice_beats_the_system_setting(open_app):
    page = open_app('light')
    page.evaluate("localStorage.setItem('pt-theme', 'dark')")
    page.reload()
    page.wait_for_selector(READY, state='attached')
    assert page_bg(page) == DARK_BG


def test_toggle_works_from_the_keyboard(open_app):
    page = open_app('dark')
    page.focus('[data-pt-toggle]')
    page.keyboard.press('Enter')
    settle(page)
    assert page_bg(page) == LIGHT_BG


def test_brand_bar_stays_black_and_links_home(open_app):
    page = open_app('light')
    assert bar_bg(page) == BAR_BG
    assert page.get_attribute('.pt-bar .pt-home', 'href') == '/vibecoded/'
    assert page.locator('.pt-bar .pt-mark').is_visible()
    assert page.locator('[data-pt-toggle]').is_visible()
    box = page.locator('[data-pt-toggle]').bounding_box()
    assert box['width'] >= 44 and box['height'] >= 44, 'toggle must be a comfortable tap target'
    over = page.evaluate('document.documentElement.scrollWidth - document.documentElement.clientWidth')
    assert over <= 0, f'page scrolls sideways by {over}px'
