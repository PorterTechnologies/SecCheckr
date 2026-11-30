// Website findings from a report written by the SecCheckr CLI (cli/seccheckr.py).
// A browser can't read another site's certificate or headers (CORS), so the CLI collects the raw
// facts and this file grades them, keeping all the judgement in one place.

SC.REPORT_TOOL = 'SecCheckr CLI';

SC.readReport = function (text) {
  let r;
  try { r = JSON.parse(text); } catch (e) { throw new Error('That file isn\'t valid JSON.'); }
  if (!r || r.tool !== SC.REPORT_TOOL || typeof r.domain !== 'string') {
    throw new Error('That file isn\'t a SecCheckr scan report. Run seccheckr.py to make one.');
  }
  r.domain = SC.normalizeDomain(r.domain);
  return r;
};

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

SC.headerFindings = function (h) {
  const area = 'site';
  const v = {};
  for (const [k, val] of Object.entries(h.values || {})) v[k.toLowerCase()] = String(val);
  const out = [];
  const steps = ['Security headers are set by the web host or a security plugin. On WordPress.com Business and Commerce plans, a headers plugin can add them; elsewhere ask your host or set them in the server config.'];
  const hsts = v['strict-transport-security'];
  const maxAge = hsts ? Number((/max-age\s*=\s*"?(\d+)/i.exec(hsts) || [])[1] || 0) : 0;
  if (!hsts) out.push(F('hdr.hsts', area, 'warn', 'No HSTS header',
    'HSTS tells browsers to always use HTTPS for your site, so a hostile Wi-Fi can\'t quietly downgrade visitors.', 5,
    { record: { type: 'Header', name: 'Strict-Transport-Security', value: 'max-age=31536000' }, steps }));
  else if (maxAge < 15552000) out.push(F('hdr.hsts-short', area, 'warn', 'HSTS is set for a short time',
    `max-age is ${maxAge} seconds; six months (15552000) or more is the norm.`, 2, { steps }));
  else out.push(F('hdr.hsts-ok', area, 'pass', 'HSTS is on', hsts));

  const csp = v['content-security-policy'];
  const frameOk = /frame-ancestors/i.test(csp || '') || /^(deny|sameorigin)$/i.test((v['x-frame-options'] || '').trim());
  if (!csp) out.push(F('hdr.csp', area, 'warn', 'No Content-Security-Policy',
    'A CSP limits which scripts can run on your pages, which blunts most injected-script attacks. It takes tuning, so start in report-only mode.', 3, { steps }));
  else out.push(F('hdr.csp-ok', area, 'pass', 'Content-Security-Policy is set', csp.length > 120 ? csp.slice(0, 117) + '…' : csp));
  if (!frameOk) out.push(F('hdr.frame', area, 'warn', 'Pages can be framed by other sites',
    'Without X-Frame-Options or frame-ancestors, another site can show your pages inside its own and trick visitors into clicking.', 3,
    { record: { type: 'Header', name: 'X-Frame-Options', value: 'SAMEORIGIN' }, steps }));
  if (!/nosniff/i.test(v['x-content-type-options'] || '')) out.push(F('hdr.nosniff', area, 'warn', 'No X-Content-Type-Options',
    'Stops browsers guessing file types, which closes a class of upload attacks.', 2,
    { record: { type: 'Header', name: 'X-Content-Type-Options', value: 'nosniff' }, steps }));
  if (!v['referrer-policy']) out.push(F('hdr.referrer', area, 'warn', 'No Referrer-Policy',
    'Links from your site may pass full page addresses to other sites.', 1,
    { record: { type: 'Header', name: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' }, steps }));
  if (!v['permissions-policy']) out.push(F('hdr.permissions', area, 'warn', 'No Permissions-Policy',
    'Lets you switch off camera, microphone and location for scripts you embed.', 1,
    { record: { type: 'Header', name: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' }, steps }));
  const leaks = ['server', 'x-powered-by'].filter(k => /\d/.test(v[k] || '')).map(k => `${k}: ${v[k]}`);
  if (leaks.length) out.push(F('hdr.leak', area, 'warn', 'Server software versions are public',
    `${leaks.join('; ')}. Version numbers help attackers pick an exploit.`, 2, { steps }));
  return out;
};

SC.webFindings = function (r) {
  const area = 'site';
  const out = [];
  const t = r.tls || {};
  if (t.error && !t.handshake) out.push(F('tls.none', area, 'fail', 'No HTTPS on the website',
    `Couldn't open a secure connection to ${t.host || r.domain}: ${t.error}`, 25,
    { steps: ['Turn on HTTPS at your web host. Most hosts, WordPress.com included, issue a free certificate automatically.'] }));
  else if (t.error) out.push(F('tls.invalid', area, 'fail', 'The certificate isn\'t trusted',
    `Browsers will show a warning: ${t.error}`, 25,
    { steps: ['Reissue the certificate at your web host, and make sure it covers both the bare domain and www.'] }));
  else if (typeof t.days_left === 'number') {
    if (t.days_left < 0) out.push(F('tls.expired', area, 'fail', 'The certificate has expired',
      `It expired on ${t.not_after}. Visitors see a full-page warning.`, 25));
    else if (t.days_left < 14) out.push(F('tls.expiring', area, 'fail', `The certificate expires in ${plural(t.days_left, 'day', 'days')}`,
      `It runs out on ${t.not_after}. Automatic renewal should have happened by now; check the host.`, 15));
    else if (t.days_left < 30) out.push(F('tls.soon', area, 'warn', `The certificate expires in ${t.days_left} days`,
      `It runs out on ${t.not_after}. Fine if your host renews automatically; worth checking if not.`, 5));
    else out.push(F('tls.ok', area, 'pass', 'The certificate is valid',
      `Issued by ${t.issuer || 'a trusted authority'}, good until ${t.not_after} (${t.days_left} days).`));
  }

  const h = r.http || {};
  if (h.redirects_to_https === false) out.push(F('http.noredirect', area, 'fail', 'http:// doesn\'t redirect to https://',
    'Visitors who type the plain address stay on an unencrypted connection.', 10,
    { steps: ['Turn on "force HTTPS" (sometimes called "redirect to HTTPS") at your web host.'] }));
  else if (h.redirects_to_https) out.push(F('http.redirect-ok', area, 'pass', 'http:// redirects to https://', (h.chain || []).join(' → ')));

  if (r.headers && r.headers.values) out.push(...SC.headerFindings(r.headers));

  const l = r.links;
  if (l) {
    const bi = l.broken_internal || [], bo = l.broken_outbound || [], mixed = l.mixed_content || [], chains = l.redirect_chains || [];
    const sample = (list, k) => list.slice(0, 3).map(x => `${x[k]}${x.status ? ` (${x.status})` : ''}`).join(', ');
    if (bi.length) out.push(F('links.internal', area, 'fail', plural(bi.length, 'broken link on your own site', 'broken links on your own site'),
      `For example ${sample(bi, 'url')}. The full list, with the page each is on, is below.`, Math.min(10, 2 * bi.length), { list: bi }));
    if (bo.length) out.push(F('links.outbound', area, 'warn', plural(bo.length, 'broken link to another site', 'broken links to other sites'),
      `For example ${sample(bo, 'url')}.`, Math.min(4, bo.length), { list: bo }));
    if (mixed.length) out.push(F('links.mixed', area, 'fail', plural(mixed.length, 'insecure file on secure pages', 'insecure files on secure pages'),
      'These load over http:// on an https:// page, so browsers block them or flag the page as not fully secure.', 8, { list: mixed }));
    if (chains.length) out.push(F('links.chains', area, chains.length > 5 ? 'warn' : 'info', plural(chains.length, 'link goes through several redirects', 'links go through several redirects'),
      'Each hop slows the page a little. Point the links at the final address.', chains.length > 5 ? 1 : 0, { list: chains }));
    if (!bi.length && !bo.length && !mixed.length) out.push(F('links.ok', area, 'pass', 'No broken links found',
      `Checked ${plural(l.pages_crawled || 0, 'page', 'pages')} and ${plural(l.links_checked || 0, 'link', 'links')}${l.truncated ? ' (stopped at the page limit)' : ''}.`));
  }
  return out;
};
