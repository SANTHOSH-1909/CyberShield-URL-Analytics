export const parseCsp = (v) => {
  if (!v) return null;
  const out = {};
  v.replace(/,/g, ';').split(';').map((s) => s.trim()).filter(Boolean).forEach((d) => {
    const [n, ...vals] = d.split(/\s+/);
    const k = n.toLowerCase();
    if (!(k in out)) out[k] = vals;
  });
  return out;
};

const DEFS = [
  { key: 'strict-transport-security', label: 'Strict-Transport-Security', weight: 20,
    description: 'Forces browsers to use HTTPS for all future connections to this domain, preventing SSL-stripping attacks.',
    fix: 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' },
  { key: 'content-security-policy', label: 'Content-Security-Policy', weight: 25,
    description: 'Controls which resources the browser may load, mitigating XSS and data-injection attacks.',
    fix: "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'" },
  { key: 'x-frame-options', label: 'X-Frame-Options', weight: 12,
    description: 'Prevents the page from being embedded in iframes, blocking clickjacking and UI-redressing attacks.',
    fix: "X-Frame-Options: DENY   (or CSP: frame-ancestors 'none')" },
  { key: 'x-content-type-options', label: 'X-Content-Type-Options', weight: 8,
    description: 'Prevents MIME-type sniffing, reducing exposure to drive-by download attacks.', fix: 'X-Content-Type-Options: nosniff' },
  { key: 'referrer-policy', label: 'Referrer-Policy', weight: 8,
    description: 'Controls how much referrer information is sent with requests, protecting URL privacy.', fix: 'Referrer-Policy: strict-origin-when-cross-origin' },
  { key: 'permissions-policy', label: 'Permissions-Policy', weight: 7,
    description: 'Restricts which browser features (camera, microphone, geolocation) scripts may use.', fix: 'Permissions-Policy: camera=(), microphone=(), geolocation=()' },
  { key: 'cross-origin-opener-policy', label: 'Cross-Origin-Opener-Policy', weight: 6,
    description: 'Isolates the browsing context to prevent cross-origin window access and Spectre-style attacks.', fix: 'Cross-Origin-Opener-Policy: same-origin' },
  { key: 'cross-origin-embedder-policy', label: 'Cross-Origin-Embedder-Policy', weight: 4,
    description: 'Blocks loading cross-origin resources without explicit permission.', fix: 'Cross-Origin-Embedder-Policy: require-corp' },
  { key: 'cross-origin-resource-policy', label: 'Cross-Origin-Resource-Policy', weight: 4,
    description: 'Stops other origins from reading this site’s resources (side-channel protection).', fix: 'Cross-Origin-Resource-Policy: same-origin' },
  { key: 'x-xss-protection', label: 'X-XSS-Protection', weight: 0,
    description: 'Legacy XSS auditor for old browsers. Modern guidance is to disable it (0) and rely on CSP.', fix: 'X-XSS-Protection: 0' },
];

function evaluate(key, v, headers, csp) {
  const val = (v || '').trim();
  switch (key) {
    case 'strict-transport-security': {
      if (!val) return ['missing'];
      const age = Number(/max-age=(\d+)/i.exec(val)?.[1] ?? 0);
      if (age < 15552000) return ['weak', `max-age is ${age}s; use at least 15552000 (180 days)`];
      return ['pass', /includeSubDomains/i.test(val) ? '' : 'Consider includeSubDomains'];
    }
    case 'content-security-policy': {
      if (!csp) {
        return headers['content-security-policy-report-only']
          ? ['weak', 'Only Content-Security-Policy-Report-Only is set — it reports but does not enforce']
          : ['missing'];
      }
      const script = csp['script-src'] || csp['default-src'] || [];
      const has = (t) => script.some((x) => x.toLowerCase() === t);
      const strong = script.some((x) => /^'(nonce-|sha(256|384|512)-)/i.test(x)) || has("'strict-dynamic'");
      const issues = [];
      if (!csp['script-src'] && !csp['default-src']) issues.push('no script-src/default-src directive');
      if (has("'unsafe-eval'")) issues.push("allows 'unsafe-eval'");
      if (has("'unsafe-inline'") && !strong) issues.push("allows 'unsafe-inline' without nonce/hash");
      if (script.some((x) => ['*', 'https:', 'http:', 'data:'].includes(x))) issues.push('wildcard or scheme-wide script source');
      if (!csp['object-src'] && !csp['default-src']) issues.push('object-src not restricted');
      return issues.length ? ['weak', issues.join('; ')] : ['pass'];
    }
    case 'x-frame-options': {
      const fa = csp?.['frame-ancestors'];
      if (fa) return ['pass', `Covered by CSP frame-ancestors ${fa.join(' ')}`];
      const u = val.toUpperCase();
      if (!val) return ['missing'];
      if (u === 'DENY' || u === 'SAMEORIGIN') return ['pass'];
      return ['weak', 'Value is invalid or obsolete (ALLOW-FROM is ignored by modern browsers)'];
    }
    case 'x-content-type-options': return val.toLowerCase() === 'nosniff' ? ['pass'] : val ? ['weak', 'Value must be nosniff'] : ['missing'];
    case 'referrer-policy': {
      if (!val) return ['missing'];
      const last = val.split(',').pop().trim().toLowerCase();
      return ['unsafe-url', 'no-referrer-when-downgrade'].includes(last) ? ['weak', `${last} leaks full URLs`] : ['pass'];
    }
    case 'permissions-policy': return val || headers['feature-policy'] ? ['pass'] : ['missing'];
    case 'cross-origin-opener-policy': {
      if (!val) return ['missing'];
      return /same-origin/i.test(val) ? ['pass'] : ['weak', 'unsafe-none provides no isolation'];
    }
    case 'cross-origin-embedder-policy': return /require-corp|credentialless/i.test(val) ? ['pass'] : val ? ['weak'] : ['missing'];
    case 'cross-origin-resource-policy': return val ? ['pass'] : ['missing'];
    case 'x-xss-protection': {
      if (!val) return ['info', 'Not set — acceptable; modern browsers ignore it'];
      return val.startsWith('0') ? ['pass', 'Disabled, as OWASP recommends'] : ['weak', 'Legacy auditor can introduce vulnerabilities; set to 0'];
    }
    default: return ['missing'];
  }
}

export const gradeOf = (s) => (s >= 95 ? 'A+' : s >= 90 ? 'A' : s >= 80 ? 'B' : s >= 70 ? 'C' : s >= 60 ? 'D' : s >= 50 ? 'E' : 'F');

export function analyzeHeaders(headers, { isHttps }) {
  const csp = parseCsp(headers['content-security-policy']);
  let earned = 0, total = 0;
  const items = DEFS.map((d) => {
    const raw = headers[d.key];
    const [status, note] = evaluate(d.key, raw, headers, csp);
    if (d.weight) { total += d.weight; earned += status === 'pass' ? d.weight : status === 'weak' ? d.weight * 0.5 : 0; }
    return { key: d.key, label: d.label, status, value: raw || null, note: note || '', description: d.description,
      fix: status === 'pass' || status === 'info' ? null : d.fix, weight: d.weight };
  });
  // HSTS is meaningless on plain HTTP
  const score = Math.round((earned / total) * 100);
  const disclosure = [];
  if (headers.server && /\d/.test(headers.server)) disclosure.push({ header: 'Server', value: headers.server });
  if (headers['x-powered-by']) disclosure.push({ header: 'X-Powered-By', value: headers['x-powered-by'] });
  if (headers['x-aspnet-version']) disclosure.push({ header: 'X-AspNet-Version', value: headers['x-aspnet-version'] });
  return {
    isHttps, score, grade: gradeOf(score), items, disclosure,
    counts: {
      pass: items.filter((i) => i.status === 'pass').length,
      weak: items.filter((i) => i.status === 'weak').length,
      missing: items.filter((i) => i.status === 'missing').length,
    },
  };
}
