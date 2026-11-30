// DNS over HTTPS. The browser asks a public resolver's JSON API directly; nothing goes to Porter Tech.
SC.TYPES = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, DS: 43, CAA: 257 };

// Keep the origins in step with DOH in build.py (they make up the page's connect-src).
SC.RESOLVERS = [
  { name: 'Cloudflare', url: (n, t) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(n)}&type=${t}`,
    headers: { accept: 'application/dns-json' } },
  { name: 'Google', url: (n, t) => `https://dns.google/resolve?name=${encodeURIComponent(n)}&type=${t}`,
    headers: {} },
];

// TXT data arrives as one or more quoted chunks: "v=spf1 include:a" " -all". Join them.
SC.joinTxt = function (data) {
  const s = String(data);
  const chunks = [...s.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map(m => m[1].replace(/\\(.)/g, '$1'));
  return chunks.length ? chunks.join('') : s;
};

// CAA may come back in RFC 3597 generic form: \# 22 00 05 69 73 73 75 65 ...
SC.decodeCaa = function (data) {
  const s = String(data).trim();
  const m = /^\\#\s+\d+\s+([0-9a-f\s]+)$/i.exec(s);
  if (!m) return s;
  const hex = m[1].replace(/\s+/g, '');
  const bytes = [];
  for (let i = 0; i + 1 < hex.length; i += 2) bytes.push(parseInt(hex.slice(i, i + 2), 16));
  if (bytes.length < 2) return s;
  const flags = bytes[0], len = bytes[1];
  const text = b => String.fromCharCode(...b);
  return `${flags} ${text(bytes.slice(2, 2 + len))} "${text(bytes.slice(2 + len))}"`;
};

SC.cleanData = function (type, data) {
  if (type === 'TXT') return SC.joinTxt(data);
  if (type === 'CAA') return SC.decodeCaa(data);
  if (type === 'NS' || type === 'CNAME') return String(data).toLowerCase().replace(/\.$/, '');
  if (type === 'MX') return String(data).toLowerCase().trim();   // keep "0 ." intact for null MX
  return String(data);
};

// Returns resolve(name, type) -> {status, ad, answers[], via}. Status follows DNS RCODEs:
// 0 answer (possibly empty), 2 SERVFAIL (often broken DNSSEC), 3 the name does not exist.
// Answers are cached for the life of the resolver, so a name is asked about once per scan.
SC.makeResolver = function (fetchFn, resolvers = SC.RESOLVERS, onQuery = null) {
  const cache = new Map();
  async function query(name, type) {
    const t = SC.TYPES[type];
    if (!t) throw new Error(`unknown record type ${type}`);
    let lastErr = null, servfail = null;
    for (const r of resolvers) {
      try {
        const res = await fetchFn(r.url(name, t), { headers: r.headers });
        if (!res.ok) throw new Error(`${r.name} answered HTTP ${res.status}`);
        const j = await res.json();
        if (typeof j.Status !== 'number') throw new Error(`${r.name} sent an unreadable answer`);
        const out = {
          status: j.Status, ad: !!j.AD, via: r.name,
          answers: (j.Answer || []).filter(a => a.type === t).map(a => SC.cleanData(type, a.data)),
        };
        if (j.Status === 2) { servfail = out; continue; }   // ask the next resolver
        return out;
      } catch (e) { lastErr = e; }
    }
    if (servfail) return servfail;
    throw new Error(`couldn't look up ${type} for ${name} (${lastErr ? lastErr.message : 'no resolver'})`);
  }
  return function resolve(name, type) {
    const key = `${String(name).toLowerCase()} ${type}`;
    if (!cache.has(key)) {
      if (onQuery) onQuery(name, type);
      cache.set(key, query(name, type));
    }
    return cache.get(key);
  };
};
