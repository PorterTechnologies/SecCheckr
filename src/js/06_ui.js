// Page rendering. Everything that came from DNS or a report file goes in as text, never as HTML.

const $ = s => document.querySelector(s);

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) el.append(kid);
  return el;
}

SC.copyText = async function (text, btn) {
  const was = btn.textContent;
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch (e) {
    btn.textContent = 'Copy failed';
  }
  setTimeout(() => { btn.textContent = was; }, 1600);
};

const STATUS_WORD = { fail: 'Fix', warn: 'Improve', pass: 'OK', info: 'Note' };
const AREAS = [
  { id: 'email', name: 'Email', blurb: 'Stops other people sending mail as you' },
  { id: 'dns', name: 'Domain and DNS', blurb: 'Keeps your domain\'s answers trustworthy' },
  { id: 'site', name: 'Website', blurb: 'Certificate, HTTPS, headers and links' },
];

function listItem(x) {
  if (x.page && x.url) return `${x.url} on ${x.page}`;
  const bits = [x.url];
  if (x.status) bits.push(`(${x.status})`);
  if (x.hops) bits.push(`(${x.hops} redirects)`);
  if (x.found_on) bits.push(`on ${x.found_on}`);
  return bits.join(' ');
}

function fixBlock(f) {
  const fx = f.fix;
  if (!fx && !f.list) return null;
  const parts = [];
  if (fx && fx.record) {
    const r = fx.record;
    const copyBtn = h('button', { type: 'button', class: 'copy', text: 'Copy value', onclick: e => SC.copyText(r.value, e.currentTarget) });
    parts.push(h('dl', { class: 'rec' },
      h('dt', { text: 'Type' }), h('dd', { text: r.type }),
      h('dt', { text: r.type === 'Header' ? 'Header' : 'Name' }), h('dd', { text: r.name }),
      h('dt', { text: 'Value' }), h('dd', { text: r.value }),
      copyBtn));
  }
  if (fx && fx.steps && fx.steps.length) parts.push(h('ol', {}, fx.steps.map(s => h('li', { text: s }))));
  if (fx && fx.note) parts.push(h('p', { class: 'note', text: fx.note }));
  if (f.list && f.list.length) {
    parts.push(h('ul', { class: 'list' }, f.list.slice(0, 200).map(x => h('li', { text: listItem(x) }))));
    if (f.list.length > 200) parts.push(h('p', { class: 'note', text: `…and ${f.list.length - 200} more in the report file.` }));
  }
  return h('div', { class: 'fix' }, parts);
}

function findingEl(f) {
  const head = [h('span', { class: 'pill', text: STATUS_WORD[f.status] }), h('span', { class: 'ft', text: f.title })];
  const detail = h('p', { class: 'fd', text: f.detail });
  const fix = fixBlock(f);
  if (!fix) return h('div', { class: `f ${f.status}`, 'data-id': f.id }, h('div', { class: 'fh' }, head), detail);
  return h('details', { class: `f ${f.status}`, 'data-id': f.id, open: f.status === 'fail' }, h('summary', {}, head), detail, fix);
}

SC.render = function (state) {
  const { dns, webFindings } = state;
  const findings = [...dns.findings, ...webFindings];
  if (!webFindings.length) findings.push({ id: 'web.pending', area: 'site', status: 'info', penalty: 0,
    title: 'Website checks not run yet', detail: 'Run seccheckr.py (see "Add the website checks" below) and open its report here to grade the certificate, headers and links.' });
  const g = SC.grade(findings);
  const ctx = dns.ctx;

  $('#card').className = `card g-${g.letter}`;
  $('#letter').textContent = g.letter;
  $('#score').textContent = `${g.score} / 100`;
  $('#kicker').textContent = webFindings.length ? 'Full grade: email, DNS and website' : 'Email and DNS grade';
  $('#verdict').textContent = dns.domain;
  const counts = $('#counts');
  counts.replaceChildren(
    h('b', { class: g.fail ? 'bad' : '', text: `${g.fail} to fix` }), ', ',
    h('b', { text: `${g.warn} to improve` }), `, ${g.pass} passed`);
  const bits = [];
  if (ctx.dnsHost) bits.push(`DNS at ${ctx.dnsHost.name}`);
  if (ctx.mailHost) bits.push(`email at ${ctx.mailHost.name}`);
  bits.push(`checked ${state.at.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}`);
  if (state.web) bits.push(`website scanned ${new Date(state.web.scanned_at).toLocaleDateString([], { dateStyle: 'medium' })}`);
  $('#hosts').textContent = bits.join(' · ');

  const ranked = SC.rank(findings);
  const top = ranked.filter(f => f.status === 'fail').slice(0, 3);
  const firsts = top.length ? top : ranked.filter(f => f.status === 'warn').slice(0, 3);
  $('#first').replaceChildren(...(firsts.length ? [
    h('h3', { class: 'firstfix', text: top.length ? 'Fix these first' : 'Nothing urgent. Worth improving:' }),
    h('ol', {}, firsts.map(f => h('li', { text: f.title }))),
  ] : [h('h3', { class: 'firstfix', text: 'Nothing to fix. Nice work.' })]));

  $('#areas').replaceChildren(...AREAS.map(a => {
    const list = ranked.filter(f => f.area === a.id);
    if (!list.length) return null;
    return h('section', { class: 'area', 'data-area': a.id },
      h('h3', {}, a.name, h('span', { text: a.blurb })),
      list.map(findingEl));
  }).filter(Boolean));
  document.title = `${dns.domain}: ${g.letter} · SecCheckr`;
};
