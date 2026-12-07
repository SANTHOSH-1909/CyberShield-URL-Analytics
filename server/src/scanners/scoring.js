import { gradeOf } from './headerScanner.js';

const SEV = { Critical: 1, High: 2, Medium: 3, Low: 4, Info: 5 };
const F = (id, title, severity, category, evidence, impact, fix) => ({ id, title, severity, priority: `P${SEV[severity]}`, order: SEV[severity], category, evidence, impact, fix });

export function analyzeHygiene({ http, probe, headers, tls, technologies }) {
  const issues = []; const isHttps = new URL(http.finalUrl).protocol === 'https:';
  const cookies = http.cookies.map((c) => {
    const p = c.split(';').map((s) => s.trim());
    const flags = p.slice(1).map((s) => s.toLowerCase());
    return { name: p[0].split('=')[0], secure: flags.includes('secure'), httpOnly: flags.includes('httponly'),
      sameSite: (flags.find((f) => f.startsWith('samesite=')) || '').split('=')[1] || null };
  });
  const mixed = isHttps ? (http.body.match(/(?:src|href)=["']http:\/\/[^"']+/gi) || []).filter((m) => /src=/i.test(m) || /\.css/i.test(m)).length : 0;
  let score = 100;
  const penalize = (n, msg) => { score -= n; issues.push(msg); };
  if (isHttps && probe && probe.reachable && !probe.redirectsToHttps) penalize(15, 'HTTP does not redirect to HTTPS');
  if (!isHttps) penalize(40, 'Final page is served over plain HTTP');
  if (isHttps && cookies.some((c) => !c.secure)) penalize(10, 'Cookies set without the Secure flag');
  if (cookies.some((c) => !c.httpOnly)) penalize(5, 'Cookies set without HttpOnly');
  if (cookies.some((c) => !c.sameSite)) penalize(5, 'Cookies set without SameSite');
  if (mixed) penalize(15, `${mixed} insecure (http://) sub-resources on an HTTPS page`);
  if (headers.disclosure.length) penalize(Math.min(15, headers.disclosure.length * 7), 'Server technology/version disclosed in headers');
  return { cookies, mixedContent: mixed, redirect: probe, disclosure: headers.disclosure, score: Math.max(0, score), issues };
}

export function buildFindings({ http, tls, headers, clickjacking, hygiene, dns, technologies }) {
  const f = []; const isHttps = new URL(http.finalUrl).protocol === 'https:';
  const H = Object.fromEntries(headers.items.map((i) => [i.key, i]));

  if (!isHttps) f.push(F('no-https', 'Site served over unencrypted HTTP', 'High', 'Encryption', `Final URL is ${http.finalUrl}`, 'Traffic can be read or modified by anyone on the network path, including credentials and session cookies.', 'Install a TLS certificate and redirect all HTTP traffic to HTTPS.'));
  if (!tls.available && isHttps) f.push(F('tls-unavailable', 'TLS handshake failed', 'Critical', 'Encryption', tls.error || 'No TLS service', 'Visitors cannot establish an encrypted connection.', 'Fix the TLS listener and certificate configuration.'));
  if (tls.available) {
    const c = tls.certificate;
    if (!tls.trusted) f.push(F('cert-untrusted', 'Certificate is not trusted', 'High', 'Encryption', tls.authError, 'Browsers show a security warning and users may be exposed to man-in-the-middle attacks.', 'Use a certificate from a trusted CA and include the full intermediate chain.'));
    if (c.daysLeft < 0) f.push(F('cert-expired', 'Certificate expired', 'Critical', 'Encryption', `Expired ${-c.daysLeft} days ago`, 'Browsers block access with a full-page warning.', 'Renew immediately and automate renewal (e.g. ACME/Let’s Encrypt).'));
    else if (c.daysLeft < 30) f.push(F('cert-expiring', 'Certificate expires soon', 'Medium', 'Encryption', `${c.daysLeft} days remaining`, 'An outage and browser warnings follow if renewal is missed.', 'Renew and set up automatic renewal with monitoring.'));
    if (!c.hostnameMatch) f.push(F('cert-mismatch', 'Certificate hostname mismatch', 'High', 'Encryption', `SANs: ${c.san.slice(0, 5).join(', ')}`, 'Browsers reject the connection because the certificate was issued for other names.', 'Issue a certificate that covers this hostname.'));
    if (tls.protocols['TLSv1'].supported || tls.protocols['TLSv1.1'].supported) f.push(F('legacy-tls', 'Legacy TLS 1.0/1.1 enabled', 'Medium', 'Encryption', Object.entries(tls.protocols).filter(([, v]) => v.supported).map(([k]) => k).join(', '), 'Old protocols have known weaknesses and are deprecated (RFC 8996).', 'Disable TLS 1.0 and 1.1; allow only TLS 1.2 and 1.3.'));
    if (tls.protocols['TLSv1.3'].supported === false) f.push(F('no-tls13', 'TLS 1.3 not supported', 'Low', 'Encryption', 'Handshake with TLS 1.3 only was rejected', 'Misses the faster, safer handshake of TLS 1.3.', 'Enable TLS 1.3 on the server or CDN.'));
  }
  if (hygiene.redirect?.reachable && !hygiene.redirect.redirectsToHttps && isHttps)
    f.push(F('no-http-redirect', 'HTTP does not redirect to HTTPS', 'Medium', 'Encryption', `http:// responded ${hygiene.redirect.status}`, 'Users who type the bare domain stay on an unencrypted connection and can be downgraded.', 'Return a 301 redirect from HTTP to HTTPS for every path.'));

  const hdr = (key, title, sevMissing, sevWeak, impact) => {
    const i = H[key];
    if (i.status === 'missing') f.push(F('hdr-' + key, `${i.label} header missing`, sevMissing, 'Headers', 'Header not present', impact, i.fix));
    else if (i.status === 'weak') f.push(F('hdr-' + key, `${i.label} is weak`, sevWeak, 'Headers', i.note || i.value, impact, i.fix));
  };
  if (isHttps) hdr('strict-transport-security', 'HSTS', 'Medium', 'Low', 'Browsers may be tricked into HTTP connections (SSL stripping).');
  hdr('content-security-policy', 'CSP', 'Medium', 'Medium', 'Without an effective CSP, an XSS bug can run attacker scripts with full page access.');
  hdr('x-content-type-options', 'XCTO', 'Low', 'Low', 'Browsers may MIME-sniff responses and execute unintended content.');
  hdr('referrer-policy', 'Referrer', 'Low', 'Low', 'Full URLs (possibly containing tokens) can leak to third parties.');
  hdr('permissions-policy', 'Permissions', 'Low', 'Low', 'Embedded or injected scripts can request powerful browser features.');
  hdr('cross-origin-opener-policy', 'COOP', 'Info', 'Info', 'Cross-origin windows can keep a reference to this page.');
  hdr('cross-origin-embedder-policy', 'COEP', 'Info', 'Info', 'Cross-origin isolation cannot be enabled.');
  hdr('cross-origin-resource-policy', 'CORP', 'Info', 'Info', 'Other origins may load this site’s resources.');

  if (clickjacking.vulnerable) f.push(F('clickjacking', 'Page can be embedded in a frame (clickjacking exposure)', clickjacking.severity, 'Clickjacking', clickjacking.summary, 'An attacker can overlay hidden frames so users unknowingly click buttons on this site.', "Send Content-Security-Policy: frame-ancestors 'none' (or 'self'), plus X-Frame-Options: DENY for legacy browsers."));
  if (hygiene.cookies.some((c) => !c.secure) && isHttps) f.push(F('cookie-secure', 'Cookies without Secure flag', 'Medium', 'Cookies', hygiene.cookies.filter((c) => !c.secure).map((c) => c.name).join(', '), 'Cookies may be sent over unencrypted connections.', 'Add the Secure attribute to all cookies.'));
  if (hygiene.cookies.some((c) => !c.httpOnly)) f.push(F('cookie-httponly', 'Cookies without HttpOnly flag', 'Low', 'Cookies', hygiene.cookies.filter((c) => !c.httpOnly).map((c) => c.name).join(', '), 'Scripts can read these cookies if XSS occurs.', 'Add HttpOnly to session/auth cookies.'));
  if (hygiene.cookies.some((c) => !c.sameSite)) f.push(F('cookie-samesite', 'Cookies without SameSite attribute', 'Low', 'Cookies', hygiene.cookies.filter((c) => !c.sameSite).map((c) => c.name).join(', '), 'Cookies may be sent on cross-site requests (CSRF risk).', 'Set SameSite=Lax or Strict.'));
  if (hygiene.mixedContent) f.push(F('mixed-content', 'Mixed content on HTTPS page', 'Medium', 'Encryption', `${hygiene.mixedContent} http:// sub-resources`, 'Insecure resources can be tampered with and weaken the page.', 'Load every sub-resource over HTTPS.'));
  if (hygiene.disclosure.length) f.push(F('info-disclosure', 'Server technology/version disclosed', 'Low', 'Information disclosure', hygiene.disclosure.map((d) => `${d.header}: ${d.value}`).join('; '), 'Version banners help attackers match known vulnerabilities.', 'Remove or genericise Server / X-Powered-By headers.'));
  if (!dns.isIpLiteral) {
    if (!dns.spf) f.push(F('no-spf', 'No SPF record', 'Low', 'DNS & email', `No v=spf1 TXT record on ${dns.root}`, 'Attackers can more easily spoof email from this domain.', 'Publish an SPF record listing authorised mail senders.'));
    if (!dns.dmarc) f.push(F('no-dmarc', 'No DMARC record', 'Low', 'DNS & email', `No _dmarc.${dns.root} TXT record`, 'Receivers have no policy for spoofed mail.', 'Publish a DMARC record, starting with p=none and moving to quarantine/reject.'));
  }
  return f.sort((a, b) => a.order - b.order);
}

const clamp = (n) => Math.max(0, Math.min(100, Math.round(n)));
export function computeScores({ tls, headers, clickjacking, hygiene, dns, technologies, http }) {
  const isHttps = new URL(http.finalUrl).protocol === 'https:';
  const encryption = clamp(isHttps ? (tls.available ? tls.score : 0) - (hygiene.redirect?.reachable && !hygiene.redirect.redirectsToHttps ? 10 : 0) - (hygiene.mixedContent ? 10 : 0) : 5);
  const cj = clickjacking.severity === 'None' ? 100 : clickjacking.severity === 'Low' ? 75 : clickjacking.severity === 'Medium' ? 40 : 10;
  const dnsEmail = clamp(40 + (dns.isIpLiteral ? 60 : (dns.spf ? 25 : 0) + (dns.dmarc ? 25 : 0) + (dns.caa?.length ? 5 : 0) + (dns.aaaa?.length ? 5 : 0)));
  const H = Object.fromEntries(headers.items.map((i) => [i.key, i.status]));
  const protection = clamp((technologies.some((t) => /CDN|WAF/.test(t.category)) ? 30 : 0) + (H['strict-transport-security'] === 'pass' ? 25 : H['strict-transport-security'] === 'weak' ? 12 : 0) + (H['content-security-policy'] === 'pass' ? 30 : H['content-security-policy'] === 'weak' ? 15 : 0) + (cj >= 75 ? 15 : 0));
  const technology = hygiene.score;
  const overall = clamp(encryption * 0.25 + headers.score * 0.25 + cj * 0.10 + dnsEmail * 0.10 + technology * 0.20 + protection * 0.10);
  return { overall, encryption, headers: headers.score, clickjacking: cj, dnsEmail, technology, protection };
}

export const riskOf = (s) => (s >= 85 ? 'Low' : s >= 65 ? 'Medium' : s >= 40 ? 'High' : 'Critical');
export { gradeOf };
