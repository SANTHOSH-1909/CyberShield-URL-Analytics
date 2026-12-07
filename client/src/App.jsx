import { useEffect, useMemo, useState } from 'react';
import { api } from './api.js';

const col = (s) => (s >= 85 ? '#00ff41' : s >= 65 ? '#c6f135' : s >= 40 ? '#ffb020' : '#ff4d4d');
const SEV = { Critical: '#ff4d4d', High: '#ff7a3d', Medium: '#ffb020', Low: '#7fd1ff', Info: '#8aa595', None: '#00ff41' };
const ST = { pass: '#00ff41', weak: '#ffb020', missing: '#ff4d4d', info: '#8aa595' };
const Badge = ({ c, children }) => <span className="badge" style={{ color: c, borderColor: c }}>{children}</span>;

function Art() {
  return (
    <svg className="bgart" viewBox="0 0 1200 800" preserveAspectRatio="xMidYMid slice" fill="none" stroke="#00ff41" strokeWidth="1" opacity=".35">
      <path d="M-50 220 C 200 120 380 330 560 190 S 900 -20 1250 140" />
      <path d="M-50 560 C 220 440 330 760 620 600 S 950 330 1250 470" />
      <path d="M320 -40 C 140 240 360 420 250 840" />
      <path d="M760 -40 C 980 200 640 380 860 840" />
      <circle cx="640" cy="420" r="230" opacity=".5" />
    </svg>
  );
}

function Ring({ value, size = 150 }) {
  const c = 2 * Math.PI * 52;
  return (
    <svg width={size} height={size} viewBox="0 0 120 120" role="img" aria-label={`Score ${value} out of 100`}>
      <circle cx="60" cy="60" r="52" fill="none" stroke="#0b2413" strokeWidth="9" />
      <circle cx="60" cy="60" r="52" fill="none" stroke={col(value)} strokeWidth="9" strokeLinecap="round" strokeDasharray={`${(value / 100) * c} ${c}`} transform="rotate(-90 60 60)" />
      <text x="60" y="68" textAnchor="middle" fontSize="30" fontWeight="900" fill={col(value)} fontFamily="Orbitron,sans-serif">{value}</text>
    </svg>
  );
}
const Bar = ({ label, v }) => (
  <div className="bar"><span>{label}</span><div className="track"><i style={{ width: v + '%', background: col(v) }} /></div><b style={{ color: col(v) }}>{v}</b></div>
);
const KV = ({ rows }) => <table><tbody>{rows.filter((r) => r[1] !== undefined).map(([k, v]) => <tr key={k}><td className="mut" style={{ width: 190 }}>{k}</td><td>{v}</td></tr>)}</tbody></table>;

function TechIcon({ t }) {
  const [bad, setBad] = useState(!t.slug);
  return bad ? <div className="ph">{t.name[0]}</div> : <img alt="" src={`https://cdn.simpleicons.org/${t.slug}/00ff41`} onError={() => setBad(true)} />;
}

/* ---------- Report tabs ---------- */
function Overview({ s, ai }) {
  const sc = s.scores;
  const top = s.findings.slice(0, 4);
  return (<>
    <div className="row c2" style={{ marginTop: 16 }}>
      <div className="panel"><h2>Score breakdown</h2>
        <Bar label="Encryption (TLS)" v={sc.encryption} /><Bar label="Security headers" v={sc.headers} /><Bar label="Clickjacking" v={sc.clickjacking} />
        <Bar label="Technology hygiene" v={sc.technology} /><Bar label="Protection" v={sc.protection} /><Bar label="DNS & email auth" v={sc.dnsEmail} />
      </div>
      <div className="panel"><h2>Scan facts</h2>
        <KV rows={[['Final URL', <code>{s.finalUrl}</code>], ['HTTP status', s.http.status], ['Protocol', s.tls.available ? s.tls.protocol : 'No TLS'],
          ['IPv4 / IPv6', `${s.dns.a?.length || 0} / ${s.dns.aaaa?.length || 0}`], ['Technologies', s.technologies.length], ['Findings', s.findings.length], ['Scan time', (s.durationMs / 1000).toFixed(1) + ' s']]} />
      </div>
    </div>
    <div className="panel ai"><h2>AI executive summary</h2>
      {ai?.status === 'ok' ? <><p>{ai.report.executiveSummary}</p><h3>Why this score</h3><p>{ai.report.riskAssessment}</p></> : <AiNote ai={ai} />}
    </div>
    <div className="panel"><h2>Top findings</h2>
      {top.length ? top.map((f) => <div key={f.id} style={{ margin: '8px 0' }}><Badge c={SEV[f.severity]}>{f.severity.toUpperCase()}</Badge> {f.title}</div>) : <p className="mut">No findings raised.</p>}
    </div>
  </>);
}

function AiNote({ ai }) {
  if (!ai) return <p className="mut">AI analyst is reading the scan results…</p>;
  if (ai.status === 'unavailable') return <p className="mut">AI analysis is off: {ai.reason} Measured results are still complete.</p>;
  return <p className="mut">AI analysis failed: {ai.reason} {ai.errors?.join(' · ')}</p>;
}

function Findings({ s, ai }) {
  const m = Object.fromEntries((ai?.status === 'ok' ? ai.report.findings || [] : []).map((f) => [f.id, f]));
  return (<>
    {s.findings.length === 0 && <div className="panel">No vulnerabilities were detected from the signals this scanner checks.</div>}
    {s.findings.map((f) => { const a = m[f.id]; return (
      <div className="card" key={f.id}>
        <div className="top"><b>{f.title}</b><span><Badge c={SEV[f.severity]}>{f.severity.toUpperCase()}</Badge> <Badge c="#9dffb8">PRIORITY {f.priority}</Badge></span></div>
        <p className="mut">Evidence: {f.evidence}</p>
        <p>{a?.explanation || f.impact}</p>
        <p><b>How to fix:</b> {a?.remediation || f.fix}</p>
        {a?.importance && <p className="mut">Importance: {a.importance}</p>}
      </div>); })}
  </>);
}

function Headers({ s }) {
  const h = s.headers;
  return (<div className="panel">
    <div style={{ display: 'flex', gap: 24, alignItems: 'center', flexWrap: 'wrap' }}>
      <Ring value={h.score} size={110} /><div><h2 style={{ marginBottom: 4 }}>Grade {h.grade}</h2>
        <span style={{ color: ST.pass }}>{h.counts.pass} pass</span> · <span style={{ color: ST.weak }}>{h.counts.weak} weak</span> · <span style={{ color: ST.missing }}>{h.counts.missing} missing</span></div>
    </div>
    <table style={{ marginTop: 14 }}><thead><tr><th>HEADER</th><th>STATUS</th><th>DETAILS</th></tr></thead><tbody>
      {h.items.map((i) => (<tr key={i.key}><td style={{ width: 230 }}><b>{i.label}</b></td><td style={{ width: 100 }}><Badge c={ST[i.status]}>{i.status.toUpperCase()}</Badge></td>
        <td><div className="mut">{i.description}</div>{i.value && <div><span className="mut">Value:</span> <code>{i.value}</code></div>}{i.note && <div style={{ color: ST.weak }}>{i.note}</div>}{i.fix && <div><span className="mut">Add:</span> <code>{i.fix}</code></div>}</td></tr>))}
    </tbody></table>
    {h.disclosure.length > 0 && <><h3>Information disclosure</h3>{h.disclosure.map((d) => <div key={d.header}><code>{d.header}: {d.value}</code></div>)}</>}
  </div>);
}

function Tls({ s, ai }) {
  const t = s.tls;
  if (!t.available) return <div className="panel"><h2>TLS unavailable</h2><p>{t.error}</p></div>;
  const c = t.certificate;
  return (<>
    <div className="panel"><div style={{ display: 'flex', gap: 24, alignItems: 'center' }}><Ring value={t.score} size={110} /><div><h2 style={{ marginBottom: 4 }}>Encryption score</h2><span className="mut">{t.trusted ? 'Certificate chain trusted' : 'Not trusted: ' + t.authError}</span></div></div>
      <KV rows={[['Negotiated protocol', t.protocol], ['Cipher', t.cipher?.name], ['ALPN', t.alpn || '—'], ['Issuer', c.issuer], ['Subject', c.subject], ['Valid from', c.validFrom.slice(0, 10)], ['Valid to', `${c.validTo.slice(0, 10)} (${c.daysLeft} days left)`], ['Public key', c.key], ['Hostname match', c.hostnameMatch ? 'Yes' : 'No'], ['Self-signed', c.selfSigned ? 'Yes' : 'No'], ['SANs', c.san.slice(0, 8).join(', ') + (c.san.length > 8 ? ` (+${c.san.length - 8})` : '')], ['SHA-256', <code>{c.fingerprint256}</code>]]} />
    </div>
    <div className="row c2">
      <div className="panel"><h2>Protocol support</h2><table><tbody>{Object.entries(t.protocols).map(([k, v]) => <tr key={k}><td>{k}</td><td><Badge c={v.supported === null ? '#8aa595' : (k === 'TLSv1' || k === 'TLSv1.1') ? (v.supported ? '#ff4d4d' : '#00ff41') : (v.supported ? '#00ff41' : '#ffb020')}>{v.supported === null ? 'UNTESTED' : v.supported ? 'ENABLED' : 'DISABLED'}</Badge></td></tr>)}</tbody></table></div>
      <div className="panel"><h2>Certificate chain</h2>{t.chain.map((x, i) => <div key={i} style={{ margin: '6px 0' }}>{i + 1}. <b>{x.subject}</b><div className="mut">issued by {x.issuer}</div></div>)}</div>
    </div>
    {t.issues.length > 0 && <div className="panel"><h2>Issues</h2><ul>{t.issues.map((i) => <li key={i}>{i}</li>)}</ul></div>}
    {ai?.status === 'ok' && <div className="panel ai"><h2>AI notes</h2><p>{ai.report.encryptionNotes}</p></div>}
  </>);
}

function Dns({ s }) {
  const d = s.dns;
  const rows = [...(d.a || []).map((x) => ['IPv4', x.address, x.ttl]), ...(d.aaaa || []).map((x) => ['IPv6', x.address, x.ttl])];
  return (<>
    <div className="panel"><h2>IP addresses (resolved via {d.resolver || 'DNS'})</h2>
      <table><thead><tr><th>TYPE</th><th>ADDRESS</th><th>TTL</th><th>REVERSE DNS</th></tr></thead><tbody>
        {rows.map((r) => <tr key={r[1]}><td>{r[0]}</td><td><code>{r[1]}</code></td><td>{r[2] ?? '—'}</td><td>{d.ptr?.[r[1]]?.join(', ') || '—'}</td></tr>)}
        {!rows.length && <tr><td colSpan="4" className="mut">No A/AAAA records returned.</td></tr>}
      </tbody></table></div>
    <div className="panel"><h2>Zone details</h2><KV rows={[['Name servers', (d.ns || []).join(', ') || '—'], ['Mail (MX)', (d.mx || []).map((m) => `${m.priority} ${m.exchange}`).join(', ') || '—'], ['CNAME', (d.cname || []).join(', ') || '—'], ['SPF', d.spf || 'Not found'], ['DMARC', d.dmarc || 'Not found'], ['CAA', (d.caa || []).join(', ') || 'Not found']]} /></div>
    <div className="panel"><h2>Redirect chain</h2><table><tbody>{s.http.chain.map((c, i) => <tr key={i}><td style={{ width: 70 }}>{c.status}</td><td><code>{c.url}</code>{c.location && <div className="mut">→ {c.location}</div>}</td><td style={{ width: 80 }}>{c.ms} ms</td></tr>)}</tbody></table></div>
  </>);
}

function Tech({ s, ai }) {
  const t = s.tls, c = t.certificate;
  return (<>
    <div className="row c3" style={{ marginTop: 16 }}>
      {s.technologies.map((x) => <div className="tech" key={x.name}><TechIcon t={x} /><div><b>{x.name}{x.version ? ' ' + x.version : ''}</b><div className="mut">{x.category}</div><div className="mut" style={{ fontSize: 12 }}>{x.purpose}</div></div></div>)}
      {!s.technologies.length && <div className="panel">No technologies could be fingerprinted from public responses.</div>}
    </div>
    <div className="panel"><h2>Encryption & certification</h2>
      {t.available ? <KV rows={[['TLS version', t.protocol], ['Cipher suite', t.cipher?.name], ['Certificate authority', c.issuerOrg || c.issuer], ['Key', c.key], ['HSTS', s.headers.items.find((i) => i.key === 'strict-transport-security').status.toUpperCase()]]} /> : <p>No TLS certificate available.</p>}
    </div>
    {ai?.status === 'ok' && <div className="panel ai"><h2>Security relevance</h2><p>{ai.report.technologyNotes}</p></div>}
    <p className="mut">Databases and private back-end runtimes cannot be detected from outside, so they are never guessed.</p>
  </>);
}

function Clickjack({ s }) {
  const c = s.clickjacking; const [force, setForce] = useState(false);
  return (<>
    <div className="panel"><div className="top" style={{ display: 'flex', justifyContent: 'space-between', gap: 12 }}><h2>{c.framable ? 'This page can be framed' : 'Framing is blocked'}</h2><Badge c={SEV[c.severity]}>{c.severity === 'None' ? 'PROTECTED' : c.severity.toUpperCase()}</Badge></div>
      <p>{c.summary}</p>
      <KV rows={[['Policy source', c.basis], ['X-Frame-Options', c.xFrameOptions || 'not set'], ['CSP frame-ancestors', c.frameAncestors?.join(' ') || 'not set']]} />
    </div>
    <div className="panel"><h2>Live embed test</h2>
      {c.framable || force ? (<>
        <p className="mut">{c.framable ? 'The headers allow embedding, so the site is loaded below inside a sandboxed frame — this is what an attacker could overlay.' : 'Forced attempt: your browser should refuse this.'}</p>
        <iframe className="frame" title="Embed test" src={s.finalUrl} sandbox="allow-scripts allow-forms allow-popups" referrerPolicy="no-referrer" />
      </>) : (<div className="blocked"><div>Embedding blocked by <b>{c.basis}</b>.<br />Browsers will refuse to render this site inside our page.<br /><br /><button className="btn ghost" onClick={() => setForce(true)}>Try embedding anyway</button></div></div>)}
    </div>
  </>);
}

function AiReport({ ai, retry }) {
  if (ai?.status !== 'ok') return <div className="panel"><AiNote ai={ai} />{ai && <button className="btn ghost" onClick={retry}>Retry AI analysis</button>}</div>;
  const r = ai.report; const L = (a) => <ul>{(a || []).map((x, i) => <li key={i}>{x}</li>)}</ul>;
  return (<div className="panel ai"><p className="mut">Generated by {ai.model} from the measured scan data only.</p>
    <h3>Executive summary</h3><p>{r.executiveSummary}</p><h3>Risk assessment</h3><p>{r.riskAssessment}</p>
    <h3>Potential user impact</h3>{L(r.userImpact)}
    <h3>Priority action plan</h3><table><tbody>{(r.priorityActionPlan || []).map((p) => <tr key={p.step}><td style={{ width: 50 }}>{p.step}</td><td>{p.action}</td></tr>)}</tbody></table>
    <h3>Prevention guidance</h3>{L(r.preventionGuidance)}<h3>Developer recommendations</h3>{L(r.developerRecommendations)}<h3>User awareness</h3>{L(r.userAwareness)}
  </div>);
}

const TABS = ['Overview', 'Findings', 'Headers', 'TLS/SSL', 'DNS & IP', 'Technologies', 'Clickjacking', 'AI Report'];
function Report({ s, onAi }) {
  const [tab, setTab] = useState('Overview'); const [pdfBusy, setPdf] = useState(false); const [pdfErr, setPdfErr] = useState('');
  const ai = s.ai;
  const dl = async () => { setPdf(true); setPdfErr(''); try { await api.pdf(s.id, s.host); } catch (e) { setPdfErr(e.message); } setPdf(false); };
  const V = { Overview: <Overview s={s} ai={ai} />, Findings: <Findings s={s} ai={ai} />, Headers: <Headers s={s} />, 'TLS/SSL': <Tls s={s} ai={ai} />, 'DNS & IP': <Dns s={s} />, Technologies: <Tech s={s} ai={ai} />, Clickjacking: <Clickjack s={s} key={s.id} />, 'AI Report': <AiReport ai={ai} retry={() => onAi(true)} /> };
  return (<>
    <div className="rephead"><Ring value={s.scores.overall} />
      <div className="t"><div className="risk" style={{ color: col(s.scores.overall) }}>{s.risk.toUpperCase()} RISK · GRADE {s.grade}</div><div className="u">{s.finalUrl}</div><div className="mut">{new Date(s.createdAt).toLocaleString()}</div></div>
      <div><button className="btn" style={{ padding: '12px 22px' }} onClick={dl} disabled={pdfBusy}>{pdfBusy ? 'BUILDING PDF…' : 'DOWNLOAD PDF'}</button>{pdfErr && <div style={{ color: '#ff9a9a', marginTop: 6 }}>{pdfErr}</div>}</div></div>
    <div className="tabs" role="tablist">{TABS.map((t) => <button key={t} role="tab" aria-selected={tab === t} className={tab === t ? 'on' : ''} onClick={() => setTab(t)}>{t}</button>)}</div>
    {V[tab]}
  </>);
}

/* ---------- Pages ---------- */
function Scanner({ scan, setScan }) {
  const [url, setUrl] = useState(''); const [busy, setBusy] = useState(false); const [err, setErr] = useState('');
  const runAi = async (id, force) => { try { const ai = await api.ai(id, force); setScan((p) => (p && p.id === id ? { ...p, ai } : p)); } catch (e) { setScan((p) => (p && p.id === id ? { ...p, ai: { status: 'failed', reason: e.message } } : p)); } };
  const go = async (e) => {
    e.preventDefault(); setErr(''); setBusy(true); setScan(null);
    try { const s = await api.scan(url); setScan(s); runAi(s.id); } catch (x) { setErr(x.message); }
    setBusy(false);
  };
  return (<>
    <section className="hero"><h1>Scan any URL.<br />See what is actually exposed.</h1>
      <p>Live DNS, TLS, header, framing and technology checks against the real site, followed by an AI analyst report you can export as PDF.</p>
      <form className="scanbox" onSubmit={go}><span>&gt;</span><input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="example.com or https://example.com/page" aria-label="URL to scan" autoFocus /><button className="btn" disabled={busy}>{busy ? 'SCANNING' : 'SCAN'}</button></form>
      {busy && <div className="busy">Running DNS, TLS, header and technology checks in parallel…<i /></div>}
      {err && <div className="err" role="alert">{err}</div>}
    </section>
    {scan && <Report s={scan} onAi={(f) => runAi(scan.id, f)} />}
  </>);
}

function Dashboard({ open }) {
  const [st, setSt] = useState(null); const [err, setErr] = useState('');
  useEffect(() => { api.stats().then(setSt).catch((e) => setErr(e.message)); }, []);
  if (err) return <div className="err">{err}</div>; if (!st) return <p className="mut">Loading…</p>;
  const max = Math.max(1, ...st.topTech.map((t) => t.count));
  return (<div style={{ marginTop: 20 }}>
    <div className="row c4"><div className="stat"><b>{st.total}</b><span>URLs scanned</span></div><div className="stat"><b>{st.avgScore}</b><span>Average score</span></div>
      <div className="stat"><b style={{ color: '#ff4d4d' }}>{st.byRisk.High + st.byRisk.Critical}</b><span>High / critical risk</span></div><div className="stat"><b>{st.byRisk.Low}</b><span>Low risk</span></div></div>
    <div className="row c2"><div className="panel"><h2>Risk distribution</h2>{Object.entries(st.byRisk).map(([k, v]) => <div className="bar" key={k}><span>{k}</span><div className="track"><i style={{ width: (st.total ? (v / st.total) * 100 : 0) + '%', background: SEV[k === 'Low' ? 'None' : k] }} /></div><b>{v}</b></div>)}</div>
      <div className="panel"><h2>Top technologies</h2>{st.topTech.map((t) => <div className="bar" key={t.name}><span>{t.name}</span><div className="track"><i style={{ width: (t.count / max) * 100 + '%', background: '#00ff41' }} /></div><b>{t.count}</b></div>)}{!st.topTech.length && <p className="mut">No data yet.</p>}</div></div>
    <div className="panel"><h2>Score timeline</h2><div className="bars">{st.timeline.map((p, i) => <i key={i} title={`${p.host}: ${p.score}`} style={{ height: p.score + '%', background: col(p.score) }} />)}</div></div>
  </div>);
}

function History({ open }) {
  const [rows, setRows] = useState([]); const [q, setQ] = useState(''); const [risk, setRisk] = useState(''); const [err, setErr] = useState(''); const [page, setPage] = useState(0);
  useEffect(() => { api.list().then(setRows).catch((e) => setErr(e.message)); }, []);
  const f = useMemo(() => rows.filter((r) => r.url.toLowerCase().includes(q.toLowerCase()) && (!risk || r.risk === risk)), [rows, q, risk]);
  const per = 10; const slice = f.slice(page * per, page * per + per);
  return (<div className="panel" style={{ marginTop: 20 }}><h2>Scan history</h2>
    <div className="hist-tools"><input placeholder="Search URL" value={q} onChange={(e) => { setQ(e.target.value); setPage(0); }} /><select value={risk} onChange={(e) => { setRisk(e.target.value); setPage(0); }}><option value="">All risk levels</option>{['Low', 'Medium', 'High', 'Critical'].map((x) => <option key={x}>{x}</option>)}</select></div>
    {err && <div className="err">{err}</div>}
    <table><thead><tr><th>URL</th><th>SCORE</th><th>RISK</th><th>SCANNED</th></tr></thead><tbody>
      {slice.map((r) => <tr key={r.id} className="click" onClick={() => open(r.id)}><td>{r.url}</td><td style={{ color: col(r.overall) }}>{r.overall}</td><td>{r.risk}</td><td>{new Date(r.createdAt).toLocaleString()}</td></tr>)}
      {!slice.length && <tr><td colSpan="4" className="mut">No scans yet.</td></tr>}</tbody></table>
    <div style={{ display: 'flex', gap: 10, marginTop: 12 }}><button className="btn ghost" disabled={page === 0} onClick={() => setPage(page - 1)}>Prev</button><span className="mut" style={{ alignSelf: 'center' }}>Page {page + 1} / {Math.max(1, Math.ceil(f.length / per))}</span><button className="btn ghost" disabled={(page + 1) * per >= f.length} onClick={() => setPage(page + 1)}>Next</button></div>
  </div>);
}

export default function App() {
  const [page, setPage] = useState('scan'); const [scan, setScan] = useState(null);
  const open = async (id) => { const s = await api.get(id); setScan(s); setPage('scan'); if (!s.ai) api.ai(id).then((ai) => setScan((p) => (p?.id === id ? { ...p, ai } : p))).catch(() => {}); };
  return (<><Art /><div className="app">
    <nav><div className="logo">CYBERSHIELD</div>{[['scan', 'Scanner'], ['dash', 'Dashboard'], ['hist', 'History']].map(([k, l]) => <button key={k} className={page === k ? 'on' : ''} onClick={() => setPage(k)}>{l}</button>)}</nav>
    {page === 'scan' && <Scanner scan={scan} setScan={setScan} />}{page === 'dash' && <Dashboard />}{page === 'hist' && <History open={open} />}
  </div></>);
}
