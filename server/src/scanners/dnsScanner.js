import { Resolver } from 'node:dns/promises';
import net from 'node:net';

const r = new Resolver({ timeout: 4000, tries: 2 });
const safe = async (fn, fb = []) => { try { return await fn(); } catch { return fb; } };
const SLD = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'ne', 'or']);

function rootDomain(host) {
  const p = host.split('.');
  if (p.length <= 2) return host;
  const tld = p[p.length - 1], sld = p[p.length - 2];
  return tld.length === 2 && SLD.has(sld) ? p.slice(-3).join('.') : p.slice(-2).join('.');
}

/** Real DNS records via the system resolver (same source as `nslookup`). */
export async function scanDns(host) {
  if (net.isIP(host)) {
    const ptr = await safe(() => r.reverse(host));
    return { isIpLiteral: true, a: net.isIPv4(host) ? [{ address: host }] : [], aaaa: net.isIPv6(host) ? [{ address: host }] : [], ptr: { [host]: ptr } };
  }
  const root = rootDomain(host);
  const [a, aaaa, cname, ns, mx, txt, caa, dmarc] = await Promise.all([
    safe(() => r.resolve4(host, { ttl: true })), safe(() => r.resolve6(host, { ttl: true })),
    safe(() => r.resolveCname(host)), safe(() => r.resolveNs(root)), safe(() => r.resolveMx(root)),
    safe(() => r.resolveTxt(root)), safe(() => r.resolveCaa(root)), safe(() => r.resolveTxt('_dmarc.' + root)),
  ]);
  const flat = (rows) => rows.map((x) => x.join(''));
  const ips = [...a, ...aaaa].map((x) => x.address).slice(0, 6);
  const ptrPairs = await Promise.all(ips.map(async (ip) => [ip, await safe(() => r.reverse(ip))]));
  return {
    host, root, resolver: 'system DNS resolver',
    a: a.map(({ address, ttl }) => ({ address, ttl })),
    aaaa: aaaa.map(({ address, ttl }) => ({ address, ttl })),
    cname, ns: ns.sort(), mx: mx.sort((x, y) => x.priority - y.priority),
    spf: flat(txt).find((t) => /^v=spf1/i.test(t)) || null,
    dmarc: flat(dmarc).find((t) => /^v=DMARC1/i.test(t)) || null,
    caa: caa.map((c) => (c.issue ? 'issue ' + c.issue : c.iodef ? 'iodef ' + c.iodef : c.issuewild ? 'issuewild ' + c.issuewild : '')).filter(Boolean),
    ptr: Object.fromEntries(ptrPairs),
  };
}
