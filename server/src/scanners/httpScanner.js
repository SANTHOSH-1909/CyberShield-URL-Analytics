import { fetch, Agent } from 'undici';
import { ScanError, assertPublicHost } from '../utils/target.js';

// Certificate trust is judged by tlsScanner, so the HTTP fetch must still work on bad certs.
const dispatcher = new Agent({ connect: { rejectUnauthorized: false } });
const UA = 'Mozilla/5.0 (compatible; CyberShieldScanner/2.0; security-analysis)';
const REDIRECTS = new Set([301, 302, 303, 307, 308]);

async function readLimited(res, limit = 1_000_000) {
  if (!res.body) return '';
  const reader = res.body.getReader(); const chunks = []; let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value); size += value.length;
    if (size >= limit) { await reader.cancel(); break; }
  }
  return Buffer.concat(chunks).toString('utf8');
}

export async function fetchChain(startUrl, { maxHops = 8, timeout = 12000 } = {}) {
  const chain = []; let url = new URL(startUrl);
  for (let hop = 0; hop <= maxHops; hop++) {
    const t0 = performance.now(); let res;
    try {
      res = await fetch(url, {
        redirect: 'manual', dispatcher, signal: AbortSignal.timeout(timeout),
        headers: { 'user-agent': UA, accept: 'text/html,application/xhtml+xml,*/*;q=0.8', 'accept-language': 'en' },
      });
    } catch (e) {
      const why = e.name === 'TimeoutError' ? 'the request timed out' : e.cause?.code || e.cause?.message || e.message;
      throw new ScanError(`Could not connect to ${url.host}: ${why}.`, 'UNREACHABLE');
    }
    const ms = Math.round(performance.now() - t0);
    const location = res.headers.get('location');
    chain.push({ url: url.href, status: res.status, location, ms });
    if (REDIRECTS.has(res.status) && location) {
      await res.body?.cancel();
      const next = new URL(location, url);
      if (!['http:', 'https:'].includes(next.protocol)) throw new ScanError('Redirected to an unsupported protocol.', 'UNREACHABLE');
      await assertPublicHost(next.hostname.replace(/^\[|\]$/g, ''));
      url = next; continue;
    }
    const headers = Object.fromEntries(res.headers);
    const cookies = res.headers.getSetCookie?.() || [];
    const ct = headers['content-type'] || '';
    const body = /html|text|xml|json/i.test(ct) ? await readLimited(res) : (await res.body?.cancel(), '');
    return { chain, finalUrl: url.href, redirected: hop > 0, status: res.status, headers, cookies, body, contentType: ct, ms };
  }
  throw new ScanError(`Too many redirects (more than ${maxHops}).`, 'UNREACHABLE');
}

export async function probeHttp(host) {
  const base = `http://${host}/`;
  try {
    const res = await fetch(base, { redirect: 'manual', dispatcher, signal: AbortSignal.timeout(6000), headers: { 'user-agent': UA } });
    const loc = res.headers.get('location'); await res.body?.cancel();
    const redirectsToHttps = REDIRECTS.has(res.status) && !!loc && new URL(loc, base).protocol === 'https:';
    return { reachable: true, status: res.status, location: loc, redirectsToHttps };
  } catch (e) {
    return { reachable: false, error: e.cause?.code || e.name };
  }
}
