import fs from 'node:fs';
import puppeteer from 'puppeteer';
import { ScanError } from '../utils/target.js';

let browserP = null;
const ARGS = ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'];
const FALLBACKS = [process.env.CHROME_PATH,
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', 'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', 'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'].filter(Boolean);

async function launch() {
  const tryPaths = async (first) => {
    if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
      try { return await puppeteer.launch({ headless: true, args: ARGS, executablePath: process.env.CHROME_PATH }); } catch { /* next */ }
    }
    try { return await puppeteer.launch({ headless: true, args: ARGS }); } catch (e) { first = e; }
    for (const p of FALLBACKS) {
      if (!fs.existsSync(p)) continue;
      try { return await puppeteer.launch({ headless: true, args: ARGS, executablePath: p }); } catch { /* next */ }
    }
    throw first;
  };
  return tryPaths();
}
const getBrowser = () => (browserP ||= launch().then((b) => { b.on('disconnected', () => { browserP = null; }); return b; }).catch((e) => { browserP = null; throw e; }));

const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const col = (s) => (s >= 85 ? '#00ff41' : s >= 65 ? '#c6f135' : s >= 40 ? '#ffb020' : '#ff4d4d');
const sevCol = { Critical: '#ff4d4d', High: '#ff7a3d', Medium: '#ffb020', Low: '#7fd1ff', Info: '#8aa595' };
const stCol = { pass: '#00ff41', weak: '#ffb020', missing: '#ff4d4d', info: '#8aa595' };
const list = (a) => (a?.length ? `<ul>${a.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : '<p class="muted">Not provided.</p>');
const bar = (label, v) => `<div class="bar"><span>${esc(label)}</span><div class="track"><i style="width:${v}%;background:${col(v)}"></i></div><b style="color:${col(v)}">${v}</b></div>`;
const ring = (v) => { const c = 2 * Math.PI * 52; return `<svg width="150" height="150" viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="none" stroke="#0e2a16" stroke-width="9"/><circle cx="60" cy="60" r="52" fill="none" stroke="${col(v)}" stroke-width="9" stroke-linecap="round" stroke-dasharray="${(v / 100) * c} ${c}" transform="rotate(-90 60 60)"/><text x="60" y="66" text-anchor="middle" font-size="30" font-weight="700" fill="${col(v)}" font-family="Consolas,monospace">${v}</text></svg>`; };

export function buildHtml(s) {
  const ai = s.ai?.status === 'ok' ? s.ai.report : null;
  const af = (id) => ai?.findings?.find((f) => f.id === id);
  const t = s.tls, cc = t.certificate;
  const dnsRows = [...(s.dns.a || []).map((x) => ['A (IPv4)', x.address, s.dns.ptr?.[x.address]?.join(', ') || '—']), ...(s.dns.aaaa || []).map((x) => ['AAAA (IPv6)', x.address, s.dns.ptr?.[x.address]?.join(', ') || '—'])];
  return `<!doctype html><html><head><meta charset="utf-8"><style>
@page{size:A4;margin:16mm 14mm 18mm}
*{box-sizing:border-box}html{background:#030503}
body{margin:0;color:#cdeed6;font:9.5pt/1.5 "Segoe UI",Helvetica,Arial,sans-serif;-webkit-print-color-adjust:exact}
h1,h2,h3,.mono{font-family:Consolas,"Courier New",monospace}
h2{font-size:13pt;color:#00ff41;margin:20px 0 8px;padding-bottom:5px;border-bottom:1px solid #12522a;letter-spacing:.04em;break-after:avoid}
h3{font-size:10.5pt;color:#9dffb8;margin:12px 0 4px;break-after:avoid}
p{margin:4px 0}.muted{color:#7da38b}
table{width:100%;border-collapse:collapse;table-layout:fixed;margin:6px 0;font-size:8.5pt}
th{background:#0a1c10;color:#00ff41;text-align:left;font-family:Consolas,monospace;font-weight:600;padding:5px 7px;border:1px solid #12522a}
td{padding:5px 7px;border:1px solid #0f3a1f;vertical-align:top;word-break:break-word;overflow-wrap:anywhere}
tr{break-inside:avoid}
.cover{height:255mm;display:flex;flex-direction:column;justify-content:space-between;break-after:page;border:1px solid #12522a;padding:18mm 14mm;background:radial-gradient(circle at 80% 15%,#062a12,#030503 60%)}
.cover h1{font-size:30pt;line-height:1.1;margin:0;color:#00ff41;letter-spacing:.06em}
.cover .sub{color:#7da38b;font-size:11pt;margin-top:6px}
.kv{display:grid;grid-template-columns:34mm 1fr;gap:5px 10px;font-size:10pt}.kv b{color:#00ff41;font-family:Consolas,monospace;font-weight:600}
.badge{display:inline-block;padding:1px 7px;border:1px solid;border-radius:3px;font:700 7.5pt Consolas,monospace}
.bar{display:grid;grid-template-columns:42mm 1fr 10mm;align-items:center;gap:8px;margin:5px 0;font-size:9pt}
.track{height:7px;background:#0e2a16;border-radius:4px;overflow:hidden}.track i{display:block;height:100%}.bar b{text-align:right;font-family:Consolas,monospace}
.card{border:1px solid #12522a;background:#07120a;padding:8px 10px;margin:7px 0;break-inside:avoid}
.card .top{display:flex;justify-content:space-between;gap:10px;align-items:baseline}
code{font-family:Consolas,monospace;color:#9dffb8;background:#0a1c10;padding:1px 4px;word-break:break-all}
ul{margin:4px 0 4px 16px;padding:0}li{margin:2px 0}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:10px}.tech{display:inline-flex;align-items:center;gap:7px;margin:3px 8px 3px 0;padding:4px 8px;border:1px solid #12522a}
.tech i{display:inline-grid;place-items:center;width:20px;height:20px;background:#00ff41;color:#001a07;font:700 9pt Consolas,monospace;font-style:normal}
.disc{margin-top:16px;font-size:8pt;color:#6d8f79;border-top:1px solid #12522a;padding-top:6px}
</style></head><body>
<section class="cover">
 <div><div class="mono" style="color:#7da38b;letter-spacing:.2em">CYBERSHIELD URL ANALYTICS</div><h1 style="margin-top:14mm">URL SECURITY<br>ASSESSMENT REPORT</h1><div class="sub">Live scan — DNS, TLS, HTTP headers, framing policy and technology fingerprint</div></div>
 <div style="display:flex;align-items:center;gap:22px">${ring(s.scores.overall)}<div><div class="mono" style="font-size:20pt;color:${col(s.scores.overall)}">${esc(s.risk.toUpperCase())} RISK</div><div class="mono muted">Grade ${esc(s.grade)} · Security score ${s.scores.overall}/100</div></div></div>
 <div class="kv"><b>Target</b><span>${esc(s.finalUrl)}</span><b>Host</b><span>${esc(s.host)}</span><b>Scanned</b><span>${esc(new Date(s.createdAt).toUTCString())}</span><b>Scan time</b><span>${(s.durationMs / 1000).toFixed(1)} s</span><b>AI analyst</b><span>${ai ? esc(s.ai.model) : 'Not included'}</span></div>
</section>

<h2>1. EXECUTIVE SUMMARY</h2>
${ai ? `<p>${esc(ai.executiveSummary)}</p><h3>Risk assessment</h3><p>${esc(ai.riskAssessment)}</p>` : `<p class="muted">AI analysis unavailable${s.ai?.reason ? ': ' + esc(s.ai.reason) : ''}. All figures below are measured directly from the scan.</p>`}
<h3>Score breakdown</h3>
${bar('Overall', s.scores.overall)}${bar('Encryption (TLS)', s.scores.encryption)}${bar('Security headers', s.scores.headers)}${bar('Clickjacking defence', s.scores.clickjacking)}${bar('Technology hygiene', s.scores.technology)}${bar('Protection layers', s.scores.protection)}${bar('DNS & email auth', s.scores.dnsEmail)}

<h2>2. DOMAIN, DNS &amp; IP</h2>
<table><tr><th style="width:26mm">Type</th><th>Address</th><th style="width:60mm">Reverse DNS</th></tr>${dnsRows.map((r) => `<tr><td>${r[0]}</td><td class="mono">${esc(r[1])}</td><td>${esc(r[2])}</td></tr>`).join('') || '<tr><td colspan="3">No A/AAAA records</td></tr>'}</table>
<table><tr><td style="width:36mm">Name servers</td><td>${esc((s.dns.ns || []).join(', ') || '—')}</td></tr><tr><td>Mail (MX)</td><td>${esc((s.dns.mx || []).map((m) => m.exchange).join(', ') || '—')}</td></tr><tr><td>SPF</td><td>${esc(s.dns.spf || 'Not found')}</td></tr><tr><td>DMARC</td><td>${esc(s.dns.dmarc || 'Not found')}</td></tr><tr><td>CAA</td><td>${esc((s.dns.caa || []).join(', ') || 'Not found')}</td></tr></table>
<h3>HTTP redirect chain</h3><table><tr><th style="width:14mm">Status</th><th>URL</th><th style="width:18mm">Time</th></tr>${s.http.chain.map((c) => `<tr><td>${c.status}</td><td class="mono">${esc(c.url)}${c.location ? '<br><span class="muted">→ ' + esc(c.location) + '</span>' : ''}</td><td>${c.ms} ms</td></tr>`).join('')}</table>

<h2>3. TLS / SSL ANALYSIS</h2>
${t.available ? `<table><tr><td style="width:38mm">Score</td><td><b style="color:${col(t.score)}">${t.score}/100</b></td></tr><tr><td>Protocol / cipher</td><td>${esc(t.protocol)} · ${esc(t.cipher?.name)}</td></tr><tr><td>Trusted</td><td>${t.trusted ? 'Yes' : 'No — ' + esc(t.authError)}</td></tr><tr><td>Issuer</td><td>${esc(cc.issuer)}</td></tr><tr><td>Subject</td><td>${esc(cc.subject)}</td></tr><tr><td>Valid</td><td>${esc(cc.validFrom.slice(0, 10))} to ${esc(cc.validTo.slice(0, 10))} (${cc.daysLeft} days left)</td></tr><tr><td>Public key</td><td>${esc(cc.key)}</td></tr><tr><td>Hostname match</td><td>${cc.hostnameMatch ? 'Yes' : 'No'}</td></tr><tr><td>SHA-256</td><td class="mono">${esc(cc.fingerprint256)}</td></tr><tr><td>Protocols</td><td>${Object.entries(t.protocols).map(([k, v]) => `${k}: ${v.supported === null ? 'untested' : v.supported ? 'enabled' : 'disabled'}`).join(' · ')}</td></tr></table>${t.issues.length ? '<h3>Issues</h3>' + list(t.issues) : ''}${ai ? `<p>${esc(ai.encryptionNotes)}</p>` : ''}` : `<p>TLS unavailable: ${esc(t.error)}</p>`}

<h2>4. SECURITY HEADERS — ${s.headers.score}/100 (GRADE ${esc(s.headers.grade)})</h2>
<table><tr><th style="width:44mm">Header</th><th style="width:19mm">Status</th><th>Value / recommended fix</th></tr>${s.headers.items.map((h) => `<tr><td><b>${esc(h.label)}</b></td><td><span class="badge" style="color:${stCol[h.status]};border-color:${stCol[h.status]}">${h.status.toUpperCase()}</span></td><td>${h.value ? `<code>${esc(h.value.slice(0, 220))}</code>` : ''}${h.note ? `<div class="muted">${esc(h.note)}</div>` : ''}${h.fix ? `<div>Add: <code>${esc(h.fix)}</code></div>` : ''}</td></tr>`).join('')}</table>

<h2>5. CLICKJACKING ASSESSMENT</h2>
<div class="card"><div class="top"><b>${s.clickjacking.framable ? 'Page can be framed' : 'Framing blocked'}</b><span class="badge" style="color:${sevCol[s.clickjacking.severity] || '#00ff41'};border-color:${sevCol[s.clickjacking.severity] || '#00ff41'}">${esc(s.clickjacking.severity.toUpperCase())}</span></div><p>${esc(s.clickjacking.summary)}</p><p class="muted">Policy source: ${esc(s.clickjacking.basis)} · X-Frame-Options: ${esc(s.clickjacking.xFrameOptions || 'not set')} · frame-ancestors: ${esc(s.clickjacking.frameAncestors?.join(' ') || 'not set')}</p></div>

<h2>6. TECHNOLOGY STACK</h2>
${s.technologies.length ? s.technologies.map((x) => `<span class="tech"><i>${esc(x.name[0])}</i><span><b>${esc(x.name)}${x.version ? ' ' + esc(x.version) : ''}</b><br><span class="muted">${esc(x.category)}</span></span></span>`).join('') : '<p class="muted">No technologies could be fingerprinted from public responses.</p>'}
${ai ? `<p>${esc(ai.technologyNotes)}</p>` : ''}

<h2>7. VULNERABILITY FINDINGS (${s.findings.length})</h2>
${s.findings.map((f) => { const a = af(f.id); return `<div class="card"><div class="top"><b>${esc(f.title)}</b><span><span class="badge" style="color:${sevCol[f.severity]};border-color:${sevCol[f.severity]}">${f.severity.toUpperCase()}</span> <span class="badge" style="color:#9dffb8;border-color:#12522a">${f.priority}</span></span></div><p class="muted">Evidence: ${esc(f.evidence)}</p><p>${esc(a?.explanation || f.impact)}</p><p><b>Fix:</b> ${esc(a?.remediation || f.fix)}</p>${a?.importance ? `<p class="muted">Importance: ${esc(a.importance)}</p>` : ''}</div>`; }).join('') || '<p>No findings were raised.</p>'}

${ai ? `<h2>8. POTENTIAL USER RISKS</h2>${list(ai.userImpact)}<h2>9. PRIORITY ACTION PLAN</h2><table><tr><th style="width:14mm">Step</th><th>Action</th></tr>${(ai.priorityActionPlan || []).map((p) => `<tr><td>${esc(p.step)}</td><td>${esc(p.action)}</td></tr>`).join('')}</table><h2>10. PREVENTION &amp; RECOMMENDATIONS</h2><h3>Prevention</h3>${list(ai.preventionGuidance)}<h3>For developers</h3>${list(ai.developerRecommendations)}<h3>For users</h3>${list(ai.userAwareness)}` : ''}
<p class="disc">Generated by CyberShield URL Analytics. This is a passive assessment of publicly observable signals; it reports potential risk, not confirmed compromise. Databases and private back-end components cannot be detected externally.</p>
</body></html>`;
}

export async function renderPdf(scan) {
  let browser;
  try { browser = await getBrowser(); } catch (e) {
    console.error('[pdf] browser launch failed:', e.message);
    throw new ScanError('PDF engine could not start (no Chrome found). Run "npx puppeteer browsers install chrome" in the server folder, or set CHROME_PATH in .env to chrome.exe / msedge.exe.', 'PDF_FAILED', 500);
  }
  const page = await browser.newPage();
  try {
    await page.setContent(buildHtml(scan), { waitUntil: 'domcontentloaded' });
    return Buffer.from(await page.pdf({
      format: 'A4', printBackground: true, displayHeaderFooter: true,
      margin: { top: '16mm', bottom: '18mm', left: '14mm', right: '14mm' },
      headerTemplate: '<span></span>',
      footerTemplate: `<div style="width:100%;font:8px Consolas,monospace;color:#3f8f5a;padding:0 14mm;display:flex;justify-content:space-between"><span>CyberShield URL Analytics · ${esc(scan.host)}</span><span>Page <span class="pageNumber"></span> / <span class="totalPages"></span></span></div>`,
    }));
  } catch (e) {
    console.error('[pdf] render failed:', e);
    throw new ScanError('PDF rendering failed: ' + e.message, 'PDF_FAILED', 500);
  } finally { await page.close().catch(() => {}); }
}
