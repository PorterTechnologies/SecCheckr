// Who hosts the DNS and the mail, from the NS and MX names, and where to click to fix things there.
// Menu names are as of late 2026 and can move; the record itself is what matters.

SC.DNS_HOSTS = [
  { id: 'wpcom', name: 'WordPress.com', match: /(^|\.)wordpress\.com$/,
    open: d => `In WordPress.com, go to Upgrades → Domains, pick ${d} and open DNS records`, button: 'Add a record' },
  { id: 'godaddy', name: 'GoDaddy', match: /(^|\.)domaincontrol\.com$/,
    open: d => `In GoDaddy, open Domain Portfolio, pick ${d} and go to DNS`, button: 'Add New Record' },
  { id: 'cloudflare', name: 'Cloudflare', match: /(^|\.)ns\.cloudflare\.com$/,
    open: d => `In Cloudflare, pick ${d} and go to DNS → Records`, button: 'Add record' },
  { id: 'route53', name: 'Amazon Route 53', match: /(^|\.)awsdns-[0-9]+\./,
    open: d => `In the AWS console, open Route 53 → Hosted zones → ${d}`, button: 'Create record' },
  { id: 'azure', name: 'Azure DNS', match: /(^|\.)azure-dns\./,
    open: d => `In the Azure portal, open DNS zones → ${d}`, button: '+ Record set' },
  { id: 'namecheap', name: 'Namecheap', match: /(^|\.)registrar-servers\.com$/,
    open: d => `In Namecheap, open Domain List, choose Manage next to ${d} and go to Advanced DNS`, button: 'Add New Record' },
  { id: 'gcloud', name: 'Google Cloud DNS or Squarespace', match: /(^|\.)googledomains\.com$/ },
  { id: 'squarespace', name: 'Squarespace', match: /(^|\.)squarespacedns\.com$/ },
  { id: 'wix', name: 'Wix', match: /(^|\.)wixdns\.net$/ },
  { id: 'ionos', name: 'IONOS', match: /(^|\.)ui-dns\.(com|org|de|biz)$/ },
  { id: 'netsol', name: 'Network Solutions', match: /(^|\.)worldnic\.com$/ },
];

SC.MAIL_HOSTS = [
  { id: 'm365', name: 'Microsoft 365', match: /\.mail\.protection\.outlook\.com$/, spf: 'spf.protection.outlook.com' },
  { id: 'google', name: 'Google Workspace', match: /(^|\.)(google|googlemail)\.com$/, spf: '_spf.google.com' },
  { id: 'zoho', name: 'Zoho Mail', match: /(^|\.)zoho\.(com|eu|in|com\.au)$/, spf: 'zohomail.com' },
  { id: 'titan', name: 'Titan (WordPress.com email)', match: /(^|\.)titan\.email$/, spf: 'spf.titan.email' },
  { id: 'godaddy', name: 'GoDaddy email', match: /(^|\.)secureserver\.net$/, spf: 'secureserver.net' },
  { id: 'proofpoint', name: 'Proofpoint', match: /(^|\.)pphosted\.com$/ },
  { id: 'mimecast', name: 'Mimecast', match: /(^|\.)mimecast\.com$/ },
];

SC.detect = function (list, names) {
  for (const host of list) if (names.some(n => host.match.test(n))) return host;
  return null;
};

// The MX value is "10 mx.example.com"; keep the host part.
SC.mxHost = v => String(v).trim().split(/\s+/).slice(-1)[0].replace(/\.$/, '').toLowerCase();

// Steps to add one DNS record, or with edit = { type, name } to change the one that's already there,
// written for the detected host. Editing matters: a second SPF or DMARC record breaks both.
SC.dnsSteps = function (ctx, edit) {
  const h = ctx.dnsHost;
  if (edit) {
    const fix = `Find the ${edit.type} record named ${edit.name} that's already there and replace its value with the one above. Don't add a second one: two records break it.`;
    if (h && h.open) return [`${h.open(ctx.domain)}.`, fix];
    return [`Sign in wherever your DNS is hosted${h ? ` (${h.name})` : ''} and open the DNS settings for ${ctx.domain}.`, fix];
  }
  if (h && h.open) return [`${h.open(ctx.domain)} and choose ${h.button}.`];
  if (h) return [`Sign in to ${h.name}, where your DNS is hosted, and add the record in the DNS settings for ${ctx.domain}.`];
  const ns = (ctx.ns || []).slice(0, 2).join(', ');
  return [`Sign in wherever your DNS is hosted${ns ? ` (your nameservers are ${ns})` : ''} and add the record in the DNS settings for ${ctx.domain}.`];
};

SC.dkimSteps = function (ctx) {
  const d = ctx.domain, m = ctx.mailHost;
  if (m && m.id === 'm365') return [
    'In the Microsoft Defender portal, go to Email & collaboration → Policies & rules → Threat policies → Email authentication settings → DKIM.',
    `Pick ${d}. It shows two CNAME records, selector1 and selector2. Add both at your DNS host.`,
    'Once they resolve, switch "Sign messages for this domain with DKIM signatures" on.',
  ];
  if (m && m.id === 'google') return [
    'In the Google Admin console, go to Apps → Google Workspace → Gmail → Authenticate email.',
    `Pick ${d}, choose Generate new record with a 2048-bit key, and add the TXT record it shows at your DNS host.`,
    'Back in the Admin console, press Start authentication.',
  ];
  return [
    `Your email provider${m ? ` (${m.name})` : ''} creates the DKIM key. Find DKIM in its admin settings.`,
    'Add the record it gives you at your DNS host, then turn signing on.',
  ];
};

SC.dnssecSteps = function (ctx) {
  const h = ctx.dnsHost;
  if (h && h.id === 'cloudflare') return [
    `In Cloudflare, pick ${ctx.domain}, go to DNS → Settings and choose Enable DNSSEC.`,
    'Cloudflare shows a DS record. If your registrar isn\'t Cloudflare, add that DS record at the registrar.',
  ];
  return [
    `Turn DNSSEC on where your DNS is hosted${h ? ` (${h.name})` : ''}. The registrar then needs to publish the DS record it gives you; some hosts do both with one switch.`,
    'Change nothing here if you plan to move DNS hosts soon: DNSSEC has to be switched off before a move.',
  ];
};

// The SPF record we'd suggest, given what we know about the mail host.
SC.suggestSpf = function (ctx) {
  if (ctx.noMail) return 'v=spf1 -all';
  const m = ctx.mailHost;
  if (m && m.spf) return `v=spf1 include:${m.spf} ${m.id === 'm365' ? '-all' : '~all'}`;
  return 'v=spf1 include:<your email provider\'s SPF domain> ~all';
};
