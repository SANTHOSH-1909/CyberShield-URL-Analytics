import { randomUUID } from 'node:crypto';
import { normalizeUrl, assertPublicHost, ScanError } from '../utils/target.js';
import { fetchChain, probeHttp } from './httpScanner.js';
import { scanDns } from './dnsScanner.js';
import { scanTls } from './tlsScanner.js';
import { analyzeHeaders } from './headerScanner.js';
import { analyzeClickjacking } from './clickjackScanner.js';
import { detectTechnologies } from './techScanner.js';
import { analyzeHygiene, buildFindings, computeScores, riskOf, gradeOf } from './scoring.js';

export async function runScan(input, { embedOrigin } = {}) {
  const started = Date.now();
  const u = normalizeUrl(input);
  const host = u.hostname.replace(/^\[|\]$/g, '');
  await assertPublicHost(host);

  const [httpR, dnsR, tlsR, probeR] = await Promise.allSettled([
    fetchChain(u), scanDns(host), scanTls(host, u.port ? Number(u.port) : 443), u.port ? Promise.resolve(null) : probeHttp(host),
  ]);
  if (httpR.status === 'rejected')
    throw httpR.reason instanceof ScanError ? httpR.reason : new ScanError(`Scan failed: ${httpR.reason?.message || 'unknown error'}`, 'SCAN_FAILED');

  const http = httpR.value;
  const dns = dnsR.status === 'fulfilled' ? dnsR.value : { a: [], aaaa: [], ns: [], mx: [], caa: [], ptr: {}, error: String(dnsR.reason?.message) };
  const tls = tlsR.status === 'fulfilled' ? tlsR.value : { available: false, error: String(tlsR.reason?.message), score: 0, issues: [] };
  const probe = probeR.status === 'fulfilled' ? probeR.value : null;
  const isHttps = new URL(http.finalUrl).protocol === 'https:';

  const headers = analyzeHeaders(http.headers, { isHttps });
  const clickjacking = analyzeClickjacking(http.headers, embedOrigin);
  const technologies = detectTechnologies({ headers: http.headers, cookies: http.cookies, html: http.body });
  const hygiene = analyzeHygiene({ http, probe, headers, tls, technologies });
  const scores = computeScores({ tls, headers, clickjacking, hygiene, dns, technologies, http });
  const findings = buildFindings({ http, tls, headers, clickjacking, hygiene, dns, technologies });

  return {
    id: randomUUID(), url: u.href, finalUrl: http.finalUrl, host, createdAt: new Date().toISOString(), durationMs: Date.now() - started,
    http: { status: http.status, chain: http.chain, contentType: http.contentType, responseMs: http.ms, headers: http.headers },
    dns, tls, headers, clickjacking, technologies, hygiene, scores, risk: riskOf(scores.overall), grade: gradeOf(scores.overall),
    findings, ai: null,
  };
}
