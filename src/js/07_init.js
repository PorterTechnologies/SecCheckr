// Wiring: the form, the shareable #d=domain link, and opening a CLI report file.

const state = { domain: null, dns: null, web: null, webFindings: [], at: null };
let runId = 0;

function showErr(sel, msg) {
  const el = $(sel);
  el.textContent = msg || '';
  el.hidden = !msg;
}

function hashDomain() {
  const d = new URLSearchParams(location.hash.slice(1)).get('d');
  return d ? d.trim() : '';
}

async function run(raw) {
  showErr('#err', '');
  let domain;
  try { domain = SC.normalizeDomain(raw); } catch (e) { showErr('#err', e.message); return; }
  const id = ++runId;
  $('#domain').value = domain;
  if (hashDomain() !== domain) history.replaceState(null, '', `#d=${domain}`);
  if (state.web && state.web.domain !== domain) { state.web = null; state.webFindings = []; }
  let n = 0;
  const busyText = $('#busyText');
  busyText.textContent = `Checking ${domain}…`;
  $('#busy').hidden = false;
  $('#go').disabled = true;
  const resolve = SC.makeResolver((url, init) => fetch(url, init), SC.RESOLVERS,
    () => { n++; busyText.textContent = `Checking ${domain}… ${n} lookups`; });
  try {
    const dns = await SC.scanDns(domain, resolve);
    if (id !== runId) return;
    Object.assign(state, { domain, dns, at: new Date() });
    SC.render(state);
    $('#report').hidden = false;
    $('#cmd').textContent = `python seccheckr.py ${domain}`;
    $('#report').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
  } catch (e) {
    if (id !== runId) return;
    $('#report').hidden = true;
    showErr('#err', e.code === 'NXDOMAIN' ? e.message
      : 'Couldn\'t reach the public DNS resolvers (Cloudflare and Google). A network filter or ad blocker may be blocking them; try another network.');
  } finally {
    if (id === runId) { $('#busy').hidden = true; $('#go').disabled = false; }
  }
}

$('#form').addEventListener('submit', e => { e.preventDefault(); run($('#domain').value); });
$('#rerun').addEventListener('click', () => state.domain && run(state.domain));
$('#share').addEventListener('click', e => SC.copyText(location.href, e.currentTarget));
for (const b of document.querySelectorAll('[data-copy]')) {
  b.addEventListener('click', e => SC.copyText($(b.dataset.copy).textContent, e.currentTarget));
}
window.addEventListener('hashchange', () => {
  const d = hashDomain();
  if (d && d !== state.domain) run(d);
});

$('#file').addEventListener('change', async e => {
  showErr('#fileErr', '');
  const file = e.target.files && e.target.files[0];
  e.target.value = '';
  if (!file) return;
  if (file.size > 20 * 1024 * 1024) { showErr('#fileErr', 'That file is too big to be a SecCheckr report.'); return; }
  let report;
  try { report = SC.readReport(await file.text()); } catch (err) { showErr('#fileErr', err.message); return; }
  state.web = report;
  state.webFindings = SC.webFindings(report);
  if (state.domain === report.domain && state.dns) SC.render(state);
  else await run(report.domain);   // keeps state.web, since the domains now match
  $('#report').scrollIntoView({ block: 'start' });
});

const initial = hashDomain();
if (initial) run(initial);
