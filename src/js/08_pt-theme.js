// Porter Tech theme toggle v1 · Copyright (C) 2026 Porter Tech LLC · SPDX-License-Identifier: AGPL-3.0-or-later
// Source of truth: https://github.com/PorterTechnologies/vibecoded/tree/main/theme (each app keeps a copy).
// Follows the system light/dark setting until the visitor presses a [data-pt-toggle] button. The pick is
// kept in localStorage under "pt-theme", which every page under portertech.llc shares, so one choice
// carries across the directory and every app. Pages listen for "pt-themechange" on document if they
// draw something theme-dependent themselves (a map, a canvas).
const PTTheme = (() => {
  const KEY = 'pt-theme';
  const root = document.documentElement;
  const mq = typeof matchMedia === 'function' ? matchMedia('(prefers-color-scheme: light)') : null;
  const valid = (v) => (v === 'light' || v === 'dark' ? v : null);
  const stored = () => { try { return valid(localStorage.getItem(KEY)); } catch (e) { return null; } };
  const system = () => (mq && mq.matches ? 'light' : 'dark');
  const current = () => valid(root.getAttribute('data-theme')) || system();
  let last = null;

  function paint() {
    const t = current();
    const next = t === 'dark' ? 'light' : 'dark';
    const label = `Switch to ${next} theme`;
    document.querySelectorAll('[data-pt-toggle]').forEach((b) => {
      b.setAttribute('data-next', next);
      b.setAttribute('aria-label', label);
      b.title = label;
    });
    if (t !== last) {
      last = t;
      document.dispatchEvent(new CustomEvent('pt-themechange', { detail: { theme: t } }));
    }
  }

  function set(t, remember) {
    t = valid(t);
    if (t) root.setAttribute('data-theme', t); else root.removeAttribute('data-theme');
    if (remember) { try { if (t) localStorage.setItem(KEY, t); else localStorage.removeItem(KEY); } catch (e) { /* private mode: still switches */ } }
    paint();
  }

  function toggle() {
    root.classList.add('pt-anim');
    set(current() === 'dark' ? 'light' : 'dark', true);
    setTimeout(() => root.classList.remove('pt-anim'), 300);
  }

  set(stored(), false);
  document.addEventListener('click', (e) => {
    const b = e.target && e.target.closest ? e.target.closest('[data-pt-toggle]') : null;
    if (b) { e.preventDefault(); toggle(); }
  });
  if (mq) {
    const onSystem = () => { if (!stored()) paint(); };
    if (mq.addEventListener) mq.addEventListener('change', onSystem); else if (mq.addListener) mq.addListener(onSystem);
  }
  window.addEventListener('storage', (e) => { if (e.key === KEY) set(stored(), false); });
  return { current, set, toggle, KEY };
})();
