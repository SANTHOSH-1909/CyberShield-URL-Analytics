const MODELS = () => (process.env.GEMINI_MODELS || 'gemini-3-flash-preview,gemini-flash-lite-latest,gemini-flash-latest').split(',').map((s) => s.trim()).filter(Boolean);

const SYSTEM = `You are a senior cybersecurity analyst writing a URL security assessment.
Rules:
- Use ONLY the JSON scan data provided. Never invent IPs, versions, CVEs, vulnerabilities or technologies.
- If something was not measured, say it was not assessed. Do not exaggerate: describe potential risk, never claim compromise.
- Be specific: cite the actual header values, certificate facts, protocols and technologies from the data.
- Tailor fix snippets to the detected web server/CDN when one is present (e.g. nginx add_header, Apache Header set, Express helmet).
- Return ONLY a JSON object with exactly these keys:
{
 "executiveSummary": string (3-5 sentences),
 "riskAssessment": string (why the overall score and risk level were reached),
 "userImpact": string[] (what a visitor could be exposed to, each tied to evidence),
 "findings": [{"id": string (must match a provided finding id), "explanation": string, "remediation": string (concrete steps/config), "importance": string (why it matters and urgency)}],
 "encryptionNotes": string (TLS version, cipher, certificate, chain, HSTS),
 "technologyNotes": string (security relevance of the detected stack),
 "priorityActionPlan": [{"step": number, "action": string}],
 "preventionGuidance": string[],
 "developerRecommendations": string[],
 "userAwareness": string[]
}`;

const compact = (s) => ({
  url: s.finalUrl, scannedAt: s.createdAt, scores: s.scores, risk: s.risk, grade: s.grade,
  http: { status: s.http.status, redirectChain: s.http.chain.map((c) => `${c.status} ${c.url}`) },
  dns: { a: s.dns.a?.map((x) => x.address), aaaa: s.dns.aaaa?.map((x) => x.address), ns: s.dns.ns, spf: !!s.dns.spf, dmarc: !!s.dns.dmarc, caa: s.dns.caa },
  tls: s.tls.available ? { protocol: s.tls.protocol, cipher: s.tls.cipher?.name, trusted: s.tls.trusted, cert: { issuer: s.tls.certificate.issuer, daysLeft: s.tls.certificate.daysLeft, key: s.tls.certificate.key, hostnameMatch: s.tls.certificate.hostnameMatch }, protocols: Object.fromEntries(Object.entries(s.tls.protocols).map(([k, v]) => [k, v.supported])), issues: s.tls.issues } : { available: false, error: s.tls.error },
  headers: s.headers.items.map((h) => ({ header: h.label, status: h.status, value: h.value?.slice(0, 300), note: h.note })),
  clickjacking: { framable: s.clickjacking.framable, severity: s.clickjacking.severity, basis: s.clickjacking.basis, summary: s.clickjacking.summary },
  technologies: s.technologies.map((t) => `${t.name}${t.version ? ' ' + t.version : ''} (${t.category})`),
  cookies: s.hygiene.cookies, disclosure: s.hygiene.disclosure, mixedContent: s.hygiene.mixedContent,
  findings: s.findings.map(({ id, title, severity, priority, evidence }) => ({ id, title, severity, priority, evidence })),
});

export async function analyzeWithGemini(scan) {
  const key = process.env.GEMINI_API_KEY;
  if (!key) return { status: 'unavailable', reason: 'GEMINI_API_KEY is not configured on the server.' };
  const errors = [];
  for (const model of MODELS()) {
    try {
      const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`, {
        method: 'POST', signal: AbortSignal.timeout(25000),
        headers: { 'content-type': 'application/json', 'x-goog-api-key': key },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: SYSTEM }] },
          contents: [{ role: 'user', parts: [{ text: JSON.stringify(compact(scan)) }] }],
          generationConfig: { temperature: 0.2, responseMimeType: 'application/json' },
        }),
      });
      if (!res.ok) { errors.push(`${model}: HTTP ${res.status}`); continue; }
      const data = await res.json();
      const text = data.candidates?.[0]?.content?.parts?.map((p) => p.text || '').join('') || '';
      const report = JSON.parse(text.replace(/^```json|```$/g, '').trim());
      return { status: 'ok', model, generatedAt: new Date().toISOString(), report };
    } catch (e) { errors.push(`${model}: ${e.message}`); }
  }
  return { status: 'failed', reason: 'All configured Gemini models failed.', errors };
}
