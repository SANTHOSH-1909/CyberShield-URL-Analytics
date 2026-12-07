import dns from 'node:dns/promises';
import net from 'node:net';

export class ScanError extends Error {
  constructor(message, code = 'SCAN_ERROR', status = 422) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

const HOST_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/i;

export function normalizeUrl(input) {
  let raw = String(input ?? '').trim();
  if (!raw) throw new ScanError('Enter a URL to scan.', 'INVALID_URL', 400);
  if (raw.length > 2048) throw new ScanError('That URL is too long (max 2048 characters).', 'INVALID_URL', 400);
  if (/\s/.test(raw)) throw new ScanError('URLs cannot contain spaces.', 'INVALID_URL', 400);
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = 'https://' + raw;
  let u;
  try { u = new URL(raw); } catch {
    throw new ScanError('That is not a valid URL. Example: https://example.com', 'INVALID_URL', 400);
  }
  if (!['http:', 'https:'].includes(u.protocol))
    throw new ScanError('Only http:// and https:// URLs can be scanned.', 'INVALID_URL', 400);
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (!net.isIP(host) && !HOST_RE.test(host))
    throw new ScanError(`"${host}" is not a valid domain name. Use a full domain such as example.com.`, 'INVALID_URL', 400);
  u.hash = ''; u.username = ''; u.password = '';
  return u;
}

export function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  const v = ip.toLowerCase();
  if (v === '::' || v === '::1') return true;
  if (v.startsWith('::ffff:')) return isPrivateIp(v.slice(7));
  return /^f[cd]/.test(v) || /^fe[89ab]/.test(v) || v.startsWith('ff');
}

/** Resolves the host and refuses private/internal targets (SSRF protection). */
export async function assertPublicHost(host) {
  let addrs;
  if (net.isIP(host)) addrs = [{ address: host }];
  else {
    try { addrs = await dns.lookup(host, { all: true }); } catch (e) {
      if (e.code === 'ENOTFOUND' || e.code === 'ENODATA')
        throw new ScanError(`The domain "${host}" does not exist or has no IP address (DNS lookup failed). Check the spelling.`, 'DNS_FAIL');
      throw new ScanError(`DNS lookup for "${host}" failed (${e.code || e.message}). Try again shortly.`, 'DNS_FAIL');
    }
  }
  if (addrs.some((a) => isPrivateIp(a.address)))
    throw new ScanError('Scanning private, loopback or internal addresses is blocked.', 'BLOCKED', 403);
  return addrs.map((a) => a.address);
}
