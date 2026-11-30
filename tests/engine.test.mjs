// SecCheckr engine tests · Copyright (C) 2026 Porter Tech LLC · SPDX-License-Identifier: AGPL-3.0-or-later
// Runs src/js/00-05 (the DOM-free engine) in Node against a fake DNS zone.   node --test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const files = fs.readdirSync(path.join(ROOT, 'src/js')).filter(f => /^0[0-5]_.*\.js$/.test(f)).sort();
const code = files.map(f => fs.readFileSync(path.join(ROOT, 'src/js', f), 'utf8')).join('\n');
const sandbox = { URL, console };
vm.createContext(sandbox);
vm.runInContext(`'use strict';\n${code}\n;globalThis.SC = SC;`, sandbox);
const SC = sandbox.SC;

// zone: { 'name TYPE': [data...] } ; names missing entirely are NOERROR/empty unless listed in nx.
function fakeResolver(zone, { nx = [], servfail = [], ad = false } = {}) {
  const asked = [];
  const resolve = async (name, type) => {
    asked.push(`${name} ${type}`);
    const n = name.toLowerCase();
    if (servfail.includes(n)) return { status: 2, ad: false, answers: [] };
    if (nx.includes(n)) return { status: 3, ad: false, answers: [] };
    return { status: 0, ad, answers: (zone[`${n} ${type}`] || []).map(d => SC.cleanData(type, d)) };
  };
  resolve.asked = asked;
  return resolve;
}

const GOOD = {
  'good.example NS': ['ns1.wordpress.com.', 'ns2.wordpress.com.', 'ns3.wordpress.com.'],
  'good.example A': ['192.0.2.10'],
  'good.example MX': ['0 good-example.mail.protection.outlook.com.'],
  'good.example TXT': ['"v=spf1 include:spf.protection.outlook.com -all"', '"google-site-verification=abc"'],
  'spf.protection.outlook.com TXT': ['"v=spf1 ip4:40.92.0.0/15 ip4:40.107.0.0/16 -all"'],
  '_dmarc.good.example TXT': ['"v=DMARC1; p=reject; rua=mailto:dmarc@good.example"'],
  'selector1._domainkey.good.example TXT': ['"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQ"'],
  '_mta-sts.good.example TXT': ['"v=STSv1; id=20261130"'],
  '_smtp._tls.good.example TXT': ['"v=TLSRPTv1; rua=mailto:tls@good.example"'],
  'good.example DS': ['2371 13 2 ABCDEF'],
  'good.example CAA': ['0 issue "letsencrypt.org"'],
};

test('normalizeDomain accepts URLs and rejects junk', () => {
  assert.equal(SC.normalizeDomain('  https://WWW.Example.com/path?q=1 '), 'example.com');
  assert.equal(SC.normalizeDomain('shop.example.co.uk'), 'shop.example.co.uk');
  assert.equal(SC.normalizeDomain('bücher.de'), 'xn--bcher-kva.de');
  for (const bad of ['', 'localhost', '192.168.1.1', 'exa mple.com', 'example.c', '-bad.com']) {
    assert.throws(() => SC.normalizeDomain(bad), /domain/, bad);
  }
});

test('TXT chunks join and CAA generic form decodes', () => {
  assert.equal(SC.joinTxt('"v=spf1 include:a.example" " -all"'), 'v=spf1 include:a.example -all');
  assert.equal(SC.joinTxt('"say \\"hi\\""'), 'say "hi"');
  // 0 issue "letsencrypt.org"
  const hex = '00 05 69 73 73 75 65 6c 65 74 73 65 6e 63 72 79 70 74 2e 6f 72 67';
  assert.equal(SC.decodeCaa(`\\# 22 ${hex}`), '0 issue "letsencrypt.org"');
});

test('resolver falls back to the second resolver and caches', async () => {
  const calls = [];
  const resolvers = [
    { name: 'One', url: n => `one:${n}`, headers: {} },
    { name: 'Two', url: n => `two:${n}`, headers: {} },
  ];
  const fetchFn = async url => {
    calls.push(url);
    if (url.startsWith('one:')) return { ok: false, status: 503 };
    return { ok: true, json: async () => ({ Status: 0, AD: true, Answer: [{ type: 16, data: '"v=spf1 -all"' }, { type: 5, data: 'x.' }] }) };
  };
  const resolve = SC.makeResolver(fetchFn, resolvers);
  const r = await resolve('a.example', 'TXT');
  assert.deepEqual([...r.answers], ['v=spf1 -all']);
  assert.equal(r.via, 'Two');
  assert.equal(r.ad, true);
  await resolve('A.example', 'TXT');
  assert.equal(calls.length, 2, 'second lookup came from the cache');
});

test('resolver throws when every resolver fails, returns SERVFAIL when that is all it gets', async () => {
  const down = SC.makeResolver(async () => { throw new TypeError('Failed to fetch'); });
  await assert.rejects(down('a.example', 'A'), /couldn't look up A/);
  const sf = SC.makeResolver(async () => ({ ok: true, json: async () => ({ Status: 2 }) }));
  assert.equal((await sf('a.example', 'A')).status, 2);
});

test('a well-configured domain gets an A with no problems', async () => {
  const resolve = fakeResolver(GOOD, { ad: true });
  const res = await SC.scanDns('good.example', resolve);
  const bad = res.findings.filter(f => f.status === 'fail' || f.status === 'warn');
  assert.deepEqual([...bad.map(f => f.id)], []);
  assert.equal(res.ctx.dnsHost.id, 'wpcom');
  assert.equal(res.ctx.mailHost.id, 'm365');
  assert.equal(res.ctx.spfLookups, 1);
  const g = SC.grade(res.findings);
  assert.equal(g.letter, 'A');
  assert.equal(g.score, 100);
});

test('a bare domain gets F with SPF, DMARC and DKIM fixes aimed at its hosts', async () => {
  const zone = {
    'bare.example NS': ['ns51.domaincontrol.com.', 'ns52.domaincontrol.com.'],
    'bare.example A': ['192.0.2.20'],
    'bare.example MX': ['1 aspmx.l.google.com.', '5 alt1.aspmx.l.google.com.'],
  };
  const res = await SC.scanDns('bare.example', fakeResolver(zone));
  const by = Object.fromEntries(res.findings.map(f => [f.id, f]));
  assert.equal(res.ctx.dnsHost.name, 'GoDaddy');
  assert.equal(res.ctx.mailHost.name, 'Google Workspace');
  assert.equal(by['spf.missing'].fix.record.value, 'v=spf1 include:_spf.google.com ~all');
  assert.match(by['spf.missing'].fix.steps[0], /GoDaddy/);
  assert.equal(by['dmarc.missing'].fix.record.name, '_dmarc.bare.example');
  assert.match(by['dmarc.missing'].fix.record.value, /^v=DMARC1; p=none; rua=mailto:/);
  assert.match(by['dkim.missing'].fix.steps.join(' '), /Google Admin console/);
  assert.ok(by['dnssec.off'] && by['caa.missing'] && by['mtasts.missing'] && by['tlsrpt.missing']);
  assert.equal(SC.grade(res.findings).letter, 'F');
});

test('SPF lookup counting follows includes and flags more than 10', async () => {
  const zone = { 'many.example TXT': ['"v=spf1 include:a.example include:b.example mx a -all"'] };
  zone['a.example TXT'] = ['"v=spf1 include:c.example include:d.example include:e.example ~all"'];
  zone['b.example TXT'] = ['"v=spf1 include:f.example include:g.example include:h.example ~all"'];
  for (const n of 'cdefgh') zone[`${n}.example TXT`] = ['"v=spf1 ip4:192.0.2.0/24 ~all"'];
  const st = await SC.spfAnalyze(zone['many.example TXT'][0].slice(1, -1), 'many.example', fakeResolver(zone));
  assert.equal(st.lookups, 10);
  assert.equal(st.all, '-');
  zone['h.example TXT'] = ['"v=spf1 include:i.example a:x.example ~all"'];
  zone['i.example TXT'] = ['"v=spf1 ip4:192.0.2.0/24 ~all"'];
  const st2 = await SC.spfAnalyze(zone['many.example TXT'][0].slice(1, -1), 'many.example', fakeResolver(zone));
  assert.equal(st2.lookups, 12);
});

test('SPF problems: +all, two records, missing include target, loop, redirect', async () => {
  const mk = async (txt, zone = {}) => {
    const z = { 'x.example NS': ['ns1.example.net.', 'ns2.example.net.'], 'x.example TXT': txt, ...zone };
    const res = await SC.scanDns('x.example', fakeResolver(z));
    return Object.fromEntries(res.findings.map(f => [f.id, f]));
  };
  let by = await mk(['"v=spf1 +all"']);
  assert.equal(by['spf.passall'].status, 'fail');
  assert.equal(by['spf.passall'].fix.record.value, 'v=spf1 -all');
  by = await mk(['"v=spf1 -all"', '"v=spf1 include:a.example ~all"']);
  assert.ok(by['spf.multiple']);
  by = await mk(['"v=spf1 include:gone.example -all"']);
  assert.match(by['spf.errors'].detail, /gone\.example points at a name with no SPF/);
  by = await mk(['"v=spf1 include:loop.example -all"'], { 'loop.example TXT': ['"v=spf1 include:x.example ~all"'] });
  assert.match(by['spf.errors'].detail, /loops back/);
  by = await mk(['"v=spf1 redirect=_spf.x.example"'], { '_spf.x.example TXT': ['"v=spf1 ip4:192.0.2.1 -all"'] });
  assert.ok(by['spf.ok'], 'redirect supplies the -all');
  by = await mk(['"v=spf1 include:mail.all.example ?all"'], { 'mail.all.example TXT': ['"v=spf1 -all"'] });
  assert.equal(by['spf.neutral'].fix.record.value, 'v=spf1 include:mail.all.example ~all');
});

test('SPF that leaves out the detected mail provider is flagged', async () => {
  const zone = { 'm.example MX': ['10 m-example.mail.protection.outlook.com.'], 'm.example TXT': ['"v=spf1 ip4:192.0.2.1 -all"'] };
  const res = await SC.scanDns('m.example', fakeResolver(zone));
  const f = res.findings.find(x => x.id === 'spf.provider');
  assert.equal(f.fix.record.value, 'v=spf1 include:spf.protection.outlook.com ip4:192.0.2.1 -all');
});

test('DMARC: none, pct, no rua, sp=none, inherited from parent', async () => {
  const run = async (rec, name = 'd.example') => {
    const zone = { [`_dmarc.${name} TXT`]: [rec], [`${name} TXT`]: ['"v=spf1 -all"'] };
    const res = await SC.scanDns(name, fakeResolver(zone));
    return Object.fromEntries(res.findings.map(f => [f.id, f]));
  };
  let by = await run('"v=DMARC1; sp=none; p=none; rua=mailto:r@d.example"');
  assert.equal(by['dmarc.none'].fix.record.value, 'v=DMARC1; sp=none; p=quarantine; rua=mailto:r@d.example');
  by = await run('"v=DMARC1; p=quarantine; pct=25; rua=mailto:r@d.example"');
  assert.ok(by['dmarc.pct']);
  by = await run('"v=DMARC1; p=reject"');
  assert.ok(by['dmarc.norua']);
  by = await run('"v=DMARC1; p=reject; sp=none; rua=mailto:r@d.example"');
  assert.ok(by['dmarc.sp']);
  by = await run('"v=DMARC1; p=reject; rua=mailto:r@d.example"');
  assert.ok(by['dmarc.ok']);
  const zone = { '_dmarc.d.example TXT': ['"v=DMARC1; p=reject; rua=mailto:r@d.example"'] };
  const res = await SC.scanDns('shop.d.example', fakeResolver(zone));
  assert.match(res.findings.find(f => f.id === 'dmarc.ok').detail, /inherited from d\.example/);
});

test('a domain without mail gets null-MX credit and -all / reject suggestions', async () => {
  const res = await SC.scanDns('nomail.example', fakeResolver({ 'nomail.example MX': ['0 .'] }));
  const by = Object.fromEntries(res.findings.map(f => [f.id, f]));
  assert.ok(by['mx.null']);
  assert.equal(by['spf.missing'].fix.record.value, 'v=spf1 -all');
  assert.equal(by['dmarc.missing'].fix.record.value, 'v=DMARC1; p=reject');
  assert.ok(!by['dkim.missing'] && !by['mtasts.missing'], 'no mail checks for a no-mail domain');
});

test('non-existent and SERVFAIL domains', async () => {
  await assert.rejects(SC.scanDns('nope.example', fakeResolver({}, { nx: ['nope.example'] })), e => e.code === 'NXDOMAIN');
  const res = await SC.scanDns('broken.example', fakeResolver({}, { servfail: ['broken.example'] }));
  assert.deepEqual([...res.findings.map(f => f.id)], ['dns.servfail']);
  assert.equal(SC.grade(res.findings).letter, 'F');
});

test('DKIM finds Microsoft 365 selectors and spots revoked keys', async () => {
  const zone = { ...GOOD, 'selector1._domainkey.good.example TXT': ['"v=DKIM1; p="'] };
  const res = await SC.scanDns('good.example', fakeResolver(zone, { ad: true }));
  const f = res.findings.find(x => x.id === 'dkim.missing');
  assert.match(f.fix.steps[0], /Microsoft Defender portal/);
});

test('CLI report: website findings and grading', () => {
  const report = SC.readReport(JSON.stringify({
    tool: 'SecCheckr CLI', domain: 'www.good.example', scanned_at: '2026-11-30T00:00:00+00:00',
    tls: { host: 'good.example', handshake: true, error: null, days_left: 9, not_after: '2026-12-09', issuer: "Let's Encrypt" },
    http: { redirects_to_https: false, chain: ['http://good.example/'] },
    headers: { url: 'https://good.example/', status: 200, values: { server: 'Apache/2.4.41', 'strict-transport-security': 'max-age=300' } },
    links: { pages_crawled: 12, links_checked: 40, broken_internal: [{ url: 'https://good.example/old', status: 404, found_on: 'https://good.example/' }],
      broken_outbound: [], mixed_content: [{ page: 'https://good.example/', url: 'http://cdn.example/x.js' }], redirect_chains: [] },
  }));
  assert.equal(report.domain, 'good.example');
  const ids = SC.webFindings(report).map(f => f.id);
  for (const id of ['tls.expiring', 'http.noredirect', 'hdr.hsts-short', 'hdr.csp', 'hdr.frame', 'hdr.nosniff', 'hdr.leak', 'links.internal', 'links.mixed']) {
    assert.ok(ids.includes(id), id);
  }
  assert.ok(!ids.includes('links.ok'));
  assert.throws(() => SC.readReport('{"tool":"other"}'), /isn't a SecCheckr scan report/);
  assert.throws(() => SC.readReport('nope'), /isn't valid JSON/);
  const bad = SC.webFindings({ domain: 'x.example', tls: { host: 'x.example', handshake: true, error: 'certificate has expired' } });
  assert.equal(bad[0].id, 'tls.invalid');
});

test('grade bands and ranking', () => {
  const g = n => SC.grade([{ penalty: n }]).letter;
  assert.deepEqual([0, 10, 11, 20, 21, 30, 31, 40, 41, 200].map(g), ['A', 'A', 'B', 'B', 'C', 'C', 'D', 'D', 'F', 'F']);
  const r = SC.rank([{ id: 'p', status: 'pass' }, { id: 'w', status: 'warn', penalty: 1 }, { id: 'f1', status: 'fail', penalty: 5 }, { id: 'f2', status: 'fail', penalty: 20 }]);
  assert.deepEqual([...r.map(x => x.id)], ['f2', 'f1', 'w', 'p']);
});

test('fixes to an existing SPF or DMARC record say edit, never add a second one', async () => {
  const zone = {
    'mixed.example NS': ['ns1.wordpress.com.', 'ns2.wordpress.com.'],
    'mixed.example A': ['192.0.2.20'],
    // Google Workspace plus Microsoft's domain-verification placeholder MX
    'mixed.example MX': ['1 aspmx.l.google.com.', '32767 ms123456.msv1.invalid.'],
    'mixed.example TXT': ['"v=spf1 include:_spf.wpcloud.com ~all"'],
    '_spf.wpcloud.com TXT': ['"v=spf1 ip4:192.0.2.0/24 -all"'],
    '_dmarc.mixed.example TXT': ['"v=DMARC1; p=none"'],
  };
  const { findings, ctx } = await SC.scanDns('mixed.example', fakeResolver(zone));
  assert.deepEqual([...ctx.mx], ['aspmx.l.google.com'], '.invalid placeholder dropped');
  assert.equal(ctx.mailHost.id, 'google');
  for (const id of ['spf.provider', 'dmarc.none', 'dmarc.norua']) {
    const f = findings.find(x => x.id === id);
    assert.ok(f, id);
    const steps = f.fix.steps.join(' ');
    assert.match(steps, /already there/, id);
    assert.match(steps, /Don't add a second one/, id);
    assert.doesNotMatch(steps, /Add a record/, id);
  }
  assert.equal(findings.find(x => x.id === 'spf.provider').fix.record.value,
    'v=spf1 include:_spf.google.com include:_spf.wpcloud.com ~all');
  const tlsrpt = findings.find(x => x.id === 'tlsrpt.missing');
  if (tlsrpt) assert.match(tlsrpt.fix.steps[0], /choose Add a record/);
});
