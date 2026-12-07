import { parseCsp } from './headerScanner.js';

const hostOf = (s) => s.replace(/^[a-z]+:\/\//i, '').replace(/\/.*$/, '');
function listed(sources, origin) {
  if (!origin) return false;
  const o = new URL(origin);
  return sources.some((s) => {
    if (s === origin || s === o.host || s === o.hostname) return true;
    const h = hostOf(s);
    return h.startsWith('*.') && o.hostname.endsWith(h.slice(1));
  });
}

/** Evaluates framing policy the same way browsers do: CSP frame-ancestors overrides X-Frame-Options. */
export function analyzeClickjacking(headers, embedOrigin) {
  const csp = parseCsp(headers['content-security-policy']);
  const fa = csp?.['frame-ancestors'] || null;
  const xfo = (headers['x-frame-options'] || '').trim();
  const U = xfo.toUpperCase();
  let framable, basis, severity, summary;

  if (fa) {
    basis = 'CSP frame-ancestors';
    const l = fa.map((s) => s.toLowerCase());
    if (l.includes("'none'")) { framable = false; severity = 'None'; summary = "frame-ancestors 'none' blocks all embedding."; }
    else if (l.includes('*') || l.includes('https:') || l.includes('http:')) { framable = true; severity = 'High'; summary = 'frame-ancestors allows any site to embed this page.'; }
    else if (listed(fa, embedOrigin)) { framable = true; severity = 'Low'; summary = 'Only the listed origins can embed this page; this scanner’s origin is one of them.'; }
    else { framable = false; severity = 'None'; summary = `Embedding is restricted to: ${fa.join(' ')}.`; }
  } else if (U === 'DENY' || U === 'SAMEORIGIN') {
    basis = 'X-Frame-Options'; framable = false; severity = 'None';
    summary = U === 'DENY' ? 'X-Frame-Options: DENY blocks all embedding.' : 'X-Frame-Options: SAMEORIGIN only allows same-site framing.';
  } else if (xfo) {
    basis = 'X-Frame-Options (invalid)'; framable = true; severity = 'Medium';
    summary = `X-Frame-Options "${xfo}" is not honoured by modern browsers, so framing is effectively allowed.`;
  } else {
    basis = 'none'; framable = true; severity = 'High';
    summary = 'Neither X-Frame-Options nor CSP frame-ancestors is set, so any site can embed this page.';
  }
  return { framable, vulnerable: framable && severity !== 'Low', severity, basis, summary, xFrameOptions: xfo || null, frameAncestors: fa };
}
