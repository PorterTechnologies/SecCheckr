// Email and DNS checks. Each check returns findings:
//   {id, area, status: pass|warn|fail|info, title, detail, penalty, fix?: {record?, steps[], note?}}
// penalty is points off a 100-point score; see 05_grade.js.

SC.normalizeDomain = function (raw) {
  let s = String(raw || '').trim();
  if (!s) throw new Error('Type a domain, like example.com.');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'http://' + s;
  let host;
  try { host = new URL(s).hostname; } catch (e) { throw new Error('That doesn\'t look like a domain. Try something like example.com.'); }
  host = host.replace(/\.$/, '').toLowerCase();
  if (host.startsWith('www.')) host = host.slice(4);
  const labels = host.split('.');
  const ok = host.length <= 253 && labels.length >= 2 &&
    labels.every(l => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l)) &&
    /[a-z]/.test(labels[labels.length - 1]) && labels[labels.length - 1].length >= 2;
  if (!ok) throw new Error('That doesn\'t look like a domain. Try something like example.com.');
  return host;
};

const F = (id, area, status, title, detail, penalty = 0, fix = null) =>
  ({ id, area, status, title, detail, penalty, ...(fix ? { fix } : {}) });

SC.parseTags = function (rec) {
  const tags = {};
  for (const part of String(rec).split(';')) {
    const i = part.indexOf('=');
    if (i > 0) tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
  }
  return tags;
};

const isSpf = t => /^v=spf1(\s|$)/i.test(t.trim());

// Walk an SPF record and every include/redirect under it, counting the terms that cost a DNS
// lookup (RFC 7208 allows 10) and the lookups that come back empty (2 allowed).
SC.spfAnalyze = async function (record, domain, resolve) {
  const st = { lookups: 0, voids: 0, ptr: false, problems: [], includes: [], all: null };
  const seen = new Set([domain.toLowerCase()]);

  async function fetchSpf(target) {
    const r = await resolve(target, 'TXT');
    return r.answers.filter(isSpf);
  }

  async function walk(rec, depth) {
    let all = null, redirect = null;
    const subs = [];
    for (const raw of rec.trim().split(/\s+/).slice(1)) {
      const term = raw.toLowerCase();
      const q = /^[+\-~?]/.test(term) ? term[0] : '+';
      const body = /^[+\-~?]/.test(term) ? term.slice(1) : term;
      if (body.startsWith('redirect=')) { st.lookups++; redirect = body.slice(9); continue; }
      if (body.startsWith('exp=') || /^[a-z][a-z0-9_.-]*=/.test(body)) continue;   // other modifiers
      const name = body.split(/[:/]/)[0];
      const value = body.includes(':') ? body.slice(body.indexOf(':') + 1) : '';
      switch (name) {
        case 'all': all = q; break;
        case 'include': st.lookups++; subs.push(value); break;
        case 'a': case 'mx': case 'exists': st.lookups++; break;
        case 'ptr': st.lookups++; st.ptr = true; break;
        case 'ip4': case 'ip6': break;
        default: st.problems.push(`"${raw}" isn't a valid SPF term`);
      }
    }
    if (depth >= 10) { st.problems.push('includes nest more than 10 deep'); return all; }
    for (const target of subs) {
      if (!target || target.includes('%{')) continue;   // macros can't be expanded without a sender
      st.includes.push(target);
      if (seen.has(target)) { st.problems.push(`include:${target} loops back on itself`); continue; }
      seen.add(target);
      if (st.lookups > 10) continue;
      const recs = await fetchSpf(target);
      if (!recs.length) { st.voids++; st.problems.push(`include:${target} points at a name with no SPF record`); continue; }
      if (recs.length > 1) { st.problems.push(`include:${target} has more than one SPF record`); continue; }
      await walk(recs[0], depth + 1);
    }
    if (redirect && all === null) {
      st.includes.push(redirect);
      if (seen.has(redirect)) { st.problems.push(`redirect=${redirect} loops back on itself`); return all; }
      seen.add(redirect);
      const recs = await fetchSpf(redirect);
      if (recs.length !== 1) { st.voids++; st.problems.push(`redirect=${redirect} doesn't lead to exactly one SPF record`); return all; }
      return walk(recs[0], depth + 1);
    }
    return all;
  }

  st.all = await walk(record, 0);
  return st;
};

SC.checkSpf = async function (ctx, txt, resolve) {
  const area = 'email';
  const recs = txt.answers.filter(isSpf);
  const suggest = { type: 'TXT', name: ctx.domain, value: SC.suggestSpf(ctx) };
  const steps = SC.dnsSteps(ctx);
  if (!recs.length) {
    return [F('spf.missing', area, 'fail', 'No SPF record',
      ctx.noMail
        ? 'This domain doesn\'t send email, but without SPF anyone can send mail that claims to come from it.'
        : 'SPF lists the servers allowed to send email as this domain. Without it, receivers can\'t tell your mail from a spoofer\'s, and more of it lands in spam.',
      15, { record: suggest, steps })];
  }
  if (recs.length > 1) {
    return [F('spf.multiple', area, 'fail', `${recs.length} SPF records`,
      'A domain may have only one SPF record. With two or more, receivers treat SPF as broken and it protects nothing.',
      15, { steps: [...steps, 'Merge them into one TXT record that starts with v=spf1 and delete the others.'] })];
  }
  const rec = recs[0];
  const edit = SC.dnsSteps(ctx, { type: 'TXT (v=spf1)', name: ctx.domain });
  const st = await SC.spfAnalyze(rec, ctx.domain, resolve);
  ctx.spf = rec;
  ctx.spfLookups = st.lookups;
  const out = [];
  if (st.all === '+') out.push(F('spf.passall', area, 'fail', 'SPF lets anyone send as you',
    `The record ends in +all, which tells receivers every server on the internet may send as ${ctx.domain}.`,
    15, { record: { type: 'TXT', name: ctx.domain, value: rec.replace(/(^|\s)\+?all(?=\s|$)/i, '$1-all') }, steps: edit }));
  else if (st.all === '?') out.push(F('spf.neutral', area, 'warn', 'SPF ends in ?all',
    '?all means "no opinion" about servers not on the list, so it doesn\'t help block spoofing.', 6,
    { record: { type: 'TXT', name: ctx.domain, value: rec.replace(/(^|\s)\?all(?=\s|$)/i, '$1~all') }, steps: edit }));
  else if (st.all === null) out.push(F('spf.noall', area, 'warn', 'SPF has no ending rule',
    'The record never says what to do with servers that aren\'t listed. End it with ~all or -all.', 6,
    { record: { type: 'TXT', name: ctx.domain, value: `${rec} ~all` }, steps: edit }));
  if (st.lookups > 10) out.push(F('spf.lookups', area, 'fail', `SPF needs ${st.lookups} DNS lookups (limit 10)`,
    'Past 10 lookups receivers give up and treat SPF as broken. Drop includes for services you no longer use, or replace one with its ip4: ranges.',
    12, { steps: edit }));
  else if (st.lookups >= 9) out.push(F('spf.lookups-near', area, 'warn', `SPF uses ${st.lookups} of 10 DNS lookups`,
    'One more email service added to SPF will break it.', 2));
  if (st.problems.length) out.push(F('spf.errors', area, 'fail', 'SPF has errors',
    st.problems.slice(0, 4).join('; ') + '.', st.voids > 2 ? 12 : 8, { steps: edit }));
  if (st.ptr) out.push(F('spf.ptr', area, 'warn', 'SPF uses ptr',
    'The ptr mechanism is slow and deprecated; some receivers ignore it. Replace it with ip4: or a:.', 3, { steps: edit }));
  const m = ctx.mailHost;
  if (m && m.spf && !st.includes.includes(m.spf)) out.push(F('spf.provider', area, 'warn',
    `SPF doesn't list ${m.name}`,
    `Your mail is handled by ${m.name}, but SPF doesn't include ${m.spf}. Mail you send may fail SPF.`, 6,
    { record: { type: 'TXT', name: ctx.domain, value: rec.replace(/^v=spf1/i, `v=spf1 include:${m.spf}`) }, steps: edit }));
  if (!out.some(f => f.status === 'fail' || f.status === 'warn')) out.push(F('spf.ok', area, 'pass',
    'SPF is set up', `One record, ending in ${st.all}all, using ${st.lookups} of 10 DNS lookups.`));
  return out;
};

SC.checkDmarc = async function (ctx, resolve) {
  const area = 'email';
  let r = await resolve(`_dmarc.${ctx.domain}`, 'TXT');
  let recs = r.answers.filter(t => /^v=DMARC1(\s*;|\s*$)/i.test(t.trim()));
  let inherited = null;
  const labels = ctx.domain.split('.');
  if (!recs.length && labels.length > 2) {
    const parent = labels.slice(1).join('.');
    r = await resolve(`_dmarc.${parent}`, 'TXT');
    recs = r.answers.filter(t => /^v=DMARC1(\s*;|\s*$)/i.test(t.trim()));
    if (recs.length) inherited = parent;
  }
  const rua = `dmarc-reports@${ctx.domain}`;
  const steps = SC.dnsSteps(ctx);
  if (!recs.length) {
    return [F('dmarc.missing', area, 'fail', 'No DMARC record',
      'DMARC tells receivers what to do with mail that fails SPF and DKIM, and sends you reports about who is sending as you. Without it, spoofed mail from your domain gets delivered.',
      20, {
        record: { type: 'TXT', name: `_dmarc.${ctx.domain}`,
          value: ctx.noMail ? 'v=DMARC1; p=reject' : `v=DMARC1; p=none; rua=mailto:${rua}` },
        steps,
        note: ctx.noMail ? null : 'Start at p=none to collect reports. After two to four weeks with no surprises, change it to p=quarantine.',
      })];
  }
  if (recs.length > 1) return [F('dmarc.multiple', area, 'fail', `${recs.length} DMARC records`,
    'Receivers ignore DMARC when there\'s more than one record. Keep one and delete the rest.', 15, { steps })];
  const rec = recs[0];
  ctx.dmarc = rec;
  const edit = SC.dnsSteps(ctx, { type: 'TXT', name: `_dmarc.${inherited || ctx.domain}` });
  const tags = SC.parseTags(rec);
  const p = (tags.p || '').toLowerCase();
  const where = inherited ? ` (inherited from ${inherited})` : '';
  const out = [];
  if (!['none', 'quarantine', 'reject'].includes(p)) {
    out.push(F('dmarc.invalid', area, 'fail', 'DMARC record has no valid policy',
      'The record needs p=none, p=quarantine or p=reject right after v=DMARC1.', 15,
      { record: { type: 'TXT', name: `_dmarc.${inherited || ctx.domain}`, value: `v=DMARC1; p=none; rua=mailto:${rua}` }, steps: edit }));
    return out;
  }
  if (p === 'none') out.push(F('dmarc.none', area, 'warn', 'DMARC only watches',
    `The policy is p=none${where}: receivers report spoofed mail but still deliver it. Once the reports look clean, move to quarantine.`,
    10, { record: { type: 'TXT', name: `_dmarc.${inherited || ctx.domain}`, value: rec.replace(/(^|;)(\s*)p\s*=\s*none/i, '$1$2p=quarantine') }, steps: edit }));
  else if (tags.pct && Number(tags.pct) < 100) out.push(F('dmarc.pct', area, 'warn', `DMARC applies to ${tags.pct}% of mail`,
    `p=${p} with pct=${tags.pct} lets the rest of the failing mail through. Raise pct to 100 when you're ready.`, 3, { steps: edit }));
  if (!tags.rua) out.push(F('dmarc.norua', area, 'warn', 'DMARC sends no reports',
    'Without a rua= address you never learn who is sending mail as your domain.', 3,
    { record: { type: 'TXT', name: `_dmarc.${inherited || ctx.domain}`, value: `${rec.replace(/;\s*$/, '')}; rua=mailto:${rua}` }, steps: edit }));
  if (tags.sp && tags.sp.toLowerCase() === 'none' && p !== 'none') out.push(F('dmarc.sp', area, 'warn',
    'Subdomains are unprotected', `sp=none lets spoofers use made-up subdomains of ${ctx.domain}.`, 2, { steps: edit }));
  if (!out.length) out.push(F('dmarc.ok', area, 'pass', `DMARC is enforcing (p=${p})`,
    `Mail that fails SPF and DKIM is ${p === 'reject' ? 'refused' : 'sent to spam'}${where}, and reports go to ${tags.rua}.`));
  return out;
};

SC.DKIM_SELECTORS = ['selector1', 'selector2', 'google', 'default', 'k1', 'k2', 's1', 's2', 'dkim', 'mail', 'smtp', 'mxvault', 'titan1', 'zmail', 'protonmail'];

SC.checkDkim = async function (ctx, resolve) {
  const area = 'email';
  const res = await Promise.all(SC.DKIM_SELECTORS.map(async sel => {
    const r = await resolve(`${sel}._domainkey.${ctx.domain}`, 'TXT');
    const key = r.answers.find(t => /(^|;)\s*p=/i.test(t) || /v=DKIM1/i.test(t));
    return key ? { sel, revoked: /(^|;)\s*p=\s*(;|$)/i.test(key) } : null;
  }));
  const found = res.filter(Boolean);
  const live = found.filter(k => !k.revoked).map(k => k.sel);
  ctx.dkim = live;
  if (live.length) return [F('dkim.ok', area, 'pass', 'DKIM signing key found',
    `Published under ${live.join(', ')}. DKIM lets receivers prove your mail wasn't altered or forged.`)];
  return [F('dkim.missing', area, 'warn', 'No DKIM key found',
    `No key under the common selectors${ctx.mailHost ? ` for ${ctx.mailHost.name}` : ''}. Without DKIM, DMARC can only rely on SPF, which breaks when mail is forwarded. (A provider that uses an unusual selector name may still be signing; a test message's headers will show it.)`,
    8, { steps: SC.dkimSteps(ctx) })];
};

SC.checkTransport = async function (ctx, resolve) {
  const area = 'email';
  const [sts, rpt] = await Promise.all([resolve(`_mta-sts.${ctx.domain}`, 'TXT'), resolve(`_smtp._tls.${ctx.domain}`, 'TXT')]);
  const out = [];
  if (sts.answers.some(t => /^v=STSv1/i.test(t.trim()))) out.push(F('mtasts.ok', area, 'pass', 'MTA-STS is on',
    'Other mail servers must use encryption when delivering to you.'));
  else out.push(F('mtasts.missing', area, 'warn', 'No MTA-STS',
    'Mail to you can be delivered unencrypted if someone interferes with the connection. MTA-STS needs a TXT record plus a small policy file on mta-sts.' + ctx.domain + ', so it\'s a setup job rather than a single record.', 2));
  if (rpt.answers.some(t => /^v=TLSRPTv1/i.test(t.trim()))) out.push(F('tlsrpt.ok', area, 'pass', 'TLS reporting is on',
    'You get reports when another server can\'t deliver to you securely.'));
  else out.push(F('tlsrpt.missing', area, 'warn', 'No TLS reporting',
    'TLS-RPT sends you a daily report of delivery encryption failures.', 1,
    { record: { type: 'TXT', name: `_smtp._tls.${ctx.domain}`, value: `v=TLSRPTv1; rua=mailto:tls-reports@${ctx.domain}` }, steps: SC.dnsSteps(ctx) }));
  return out;
};

SC.checkDnssec = async function (ctx, nsResult, resolve) {
  const area = 'dns';
  const ds = await resolve(ctx.domain, 'DS');
  if (!ds.answers.length) return [F('dnssec.off', area, 'warn', 'DNSSEC is off',
    'DNSSEC signs your DNS so nobody can forge answers about your domain. Most small-business domains don\'t have it yet; it\'s worth turning on where your host makes it a single switch.',
    3, { steps: SC.dnssecSteps(ctx) })];
  if (nsResult.ad) return [F('dnssec.ok', area, 'pass', 'DNSSEC is on and validates', 'Answers about your domain are signed and the signatures check out.')];
  return [F('dnssec.unvalidated', area, 'warn', 'DNSSEC is published but didn\'t validate',
    'The registrar has a DS record, but the resolver didn\'t mark the answer as verified. Check the DNSSEC settings at your DNS host.', 6,
    { steps: SC.dnssecSteps(ctx) })];
};

SC.checkCaa = async function (ctx, resolve) {
  const area = 'dns';
  const r = await resolve(ctx.domain, 'CAA');
  const issuers = r.answers.map(a => /issue(wild)?\s+"([^"]*)"/i.exec(a)).filter(Boolean).map(m => m[2] || 'nobody');
  if (r.answers.length) return [F('caa.ok', area, 'pass', 'Certificate issuers are limited (CAA)',
    `Only ${[...new Set(issuers)].join(', ') || 'the listed authorities'} may issue certificates for ${ctx.domain}.`)];
  const ca = ctx.dnsHost && ctx.dnsHost.id === 'wpcom' ? 'letsencrypt.org' : null;
  return [F('caa.missing', area, 'warn', 'No CAA record',
    'Any certificate authority may issue a certificate for your domain. A CAA record limits it to the one your web host uses.', 2,
    { record: { type: 'CAA', name: ctx.domain, value: `0 issue "${ca || '<your host\'s certificate authority>'}"` },
      steps: SC.dnsSteps(ctx),
      note: ca ? 'WordPress.com issues its certificates through Let\'s Encrypt.' : 'Ask your web host which certificate authority it uses before adding this, or your next certificate renewal will fail.' })];
};

// The whole email + DNS scan. Throws on a domain that doesn't exist or resolvers we can't reach.
SC.scanDns = async function (domain, resolve) {
  const ctx = { domain };
  const [ns, a, aaaa, mx, txt] = await Promise.all([
    resolve(domain, 'NS'), resolve(domain, 'A'), resolve(domain, 'AAAA'), resolve(domain, 'MX'), resolve(domain, 'TXT')]);
  if (ns.status === 3 && a.status === 3) {
    const e = new Error(`${domain} doesn't exist in DNS. Check the spelling.`);
    e.code = 'NXDOMAIN';
    throw e;
  }
  const findings = [];
  if (ns.status === 2 || mx.status === 2 || txt.status === 2) {
    findings.push(F('dns.servfail', 'dns', 'fail', 'Public DNS can\'t answer for this domain',
      'Both Cloudflare and Google returned errors (SERVFAIL). That usually means DNSSEC is broken, often after moving DNS hosts without switching it off first. Email and the website can be unreachable for many people.',
      60, { steps: SC.dnssecSteps(ctx) }));
    return { domain, ctx, findings };
  }

  ctx.ns = ns.answers;
  ctx.dnsHost = SC.detect(SC.DNS_HOSTS, ns.answers);
  // Drop .invalid placeholders such as Microsoft's msNNNN.msv1.invalid domain-verification MX.
  const mxHosts = mx.answers.map(SC.mxHost).filter(h => !/(^|\.)invalid$/.test(h));
  ctx.mx = mxHosts;
  ctx.noMail = mxHosts.length === 1 && (mxHosts[0] === '' || mxHosts[0] === '.' || /^0\s+\.?$/.test(mx.answers[0]));
  ctx.mailHost = ctx.noMail ? null : SC.detect(SC.MAIL_HOSTS, mxHosts);

  // Nameservers
  if (!ns.answers.length) findings.push(F('ns.none', 'dns', 'info', 'No nameservers at this exact name',
    `${domain} looks like part of a larger domain. Checks run against this name only.`));
  else if (ns.answers.length < 2) findings.push(F('ns.single', 'dns', 'warn', 'Only one nameserver',
    'If that one server is down, your website and email stop resolving. Hosts normally give you at least two.', 5));
  else findings.push(F('ns.ok', 'dns', 'pass', `${ns.answers.length} nameservers${ctx.dnsHost ? ` at ${ctx.dnsHost.name}` : ''}`,
    ns.answers.slice(0, 4).join(', ')));

  // Website address
  if (a.answers.length || aaaa.answers.length) findings.push(F('web.resolves', 'site', 'pass', 'Website address resolves',
    [...a.answers, ...aaaa.answers].slice(0, 3).join(', ')));
  else findings.push(F('web.none', 'site', 'info', 'No website at this name', `${domain} has no A or AAAA record.`));

  // Mail routing
  if (ctx.noMail) findings.push(F('mx.null', 'email', 'pass', 'Marked as not receiving email (null MX)',
    'Good practice for a domain that doesn\'t use email.'));
  else if (!mxHosts.length) {
    ctx.noMail = true;
    findings.push(F('mx.none', 'email', 'info', 'This domain doesn\'t receive email',
      'There are no MX records. If you do use email here, something is wrong; if you don\'t, SPF and DMARC should still say so, to stop spoofing.'));
  } else findings.push(F('mx.ok', 'email', 'pass', `Email goes to ${ctx.mailHost ? ctx.mailHost.name : mxHosts[0]}`,
    mxHosts.slice(0, 3).join(', ')));

  const groups = await Promise.all([
    SC.checkSpf(ctx, txt, resolve),
    SC.checkDmarc(ctx, resolve),
    ctx.noMail ? [] : SC.checkDkim(ctx, resolve),
    ctx.noMail ? [] : SC.checkTransport(ctx, resolve),
    ns.answers.length ? SC.checkDnssec(ctx, ns, resolve) : [],
    SC.checkCaa(ctx, resolve),
  ]);
  for (const g of groups) findings.push(...g);
  return { domain, ctx, findings };
};
