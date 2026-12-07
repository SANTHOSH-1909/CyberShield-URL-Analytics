import tls from 'node:tls';
import net from 'node:net';
import { X509Certificate } from 'node:crypto';

function connect(host, port, extra = {}) {
  return new Promise((resolve, reject) => {
    const s = tls.connect({
      host, port, servername: net.isIP(host) ? undefined : host,
      rejectUnauthorized: false, ALPNProtocols: ['h2', 'http/1.1'], ...extra,
    }, () => resolve(s));
    s.setTimeout(8000, () => { s.destroy(); reject(new Error('Connection timed out')); });
    s.once('error', reject);
  });
}
const name = (o) => (o ? o.CN || o.O || Object.values(o).join(', ') : null);

async function probe(host, port, version) {
  try {
    const s = await connect(host, port, { minVersion: version, maxVersion: version, ciphers: 'ALL:@SECLEVEL=0' });
    const out = { supported: true, cipher: s.getCipher()?.name };
    s.destroy();
    return out;
  } catch (e) {
    const msg = String(e.message || '');
    if (/no protocols available/i.test(msg)) return { supported: null };
    return { supported: false };
  }
}

export async function scanTls(host, port = 443) {
  let socket;
  try { socket = await connect(host, port); }
  catch (e) { return { available: false, error: e.message, score: 0, issues: ['No TLS service reachable on port ' + port] }; }

  const cert = socket.getPeerCertificate(true);
  const info = {
    available: true,
    protocol: socket.getProtocol(),
    cipher: socket.getCipher(),
    alpn: socket.alpnProtocol || null,
    trusted: socket.authorized,
    authError: socket.authorizationError ? String(socket.authorizationError) : null,
  };
  if (!cert || !cert.raw) { socket.destroy(); return { ...info, score: 0, issues: ['Server presented no certificate'] }; }

  const x = new X509Certificate(cert.raw);
  const kd = x.publicKey.asymmetricKeyDetails || {};
  const keyType = x.publicKey.asymmetricKeyType;
  const key = keyType === 'rsa' ? `RSA ${kd.modulusLength}-bit` : keyType === 'ec' ? `EC ${kd.namedCurve}` : keyType;
  const validTo = new Date(cert.valid_to), validFrom = new Date(cert.valid_from);
  let selfSigned = false;
  try { selfSigned = x.issuer === x.subject && x.verify(x.publicKey); } catch { /* ignore */ }

  const chain = []; const seen = new Set(); let c = cert;
  while (c && c.fingerprint256 && !seen.has(c.fingerprint256)) {
    seen.add(c.fingerprint256);
    chain.push({ subject: name(c.subject), issuer: name(c.issuer), validTo: new Date(c.valid_to).toISOString() });
    c = c.issuerCertificate;
  }
  info.certificate = {
    subject: name(cert.subject), issuer: name(cert.issuer), issuerOrg: cert.issuer?.O || null,
    validFrom: validFrom.toISOString(), validTo: validTo.toISOString(),
    daysLeft: Math.floor((validTo - Date.now()) / 864e5),
    serial: cert.serialNumber, fingerprint256: cert.fingerprint256, key, keyBits: kd.modulusLength || null,
    san: (cert.subjectaltname || '').split(', ').map((s) => s.replace(/^DNS:/, '')).filter(Boolean),
    selfSigned, hostnameMatch: tls.checkServerIdentity(host, cert) === undefined,
  };
  info.chain = chain;
  socket.destroy();

  const versions = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];
  const res = await Promise.all(versions.map((v) => probe(host, port, v)));
  info.protocols = Object.fromEntries(versions.map((v, i) => [v, res[i]]));

  const issues = []; let score = 100;
  const cc = info.certificate, p = info.protocols;
  if (!info.trusted) { score -= 45; issues.push(`Certificate not trusted: ${info.authError || 'unknown reason'}`); }
  if (cc.selfSigned) { score -= 10; issues.push('Certificate is self-signed'); }
  if (!cc.hostnameMatch) { score -= 30; issues.push('Certificate does not match the hostname'); }
  if (cc.daysLeft < 0) { score -= 40; issues.push('Certificate has expired'); }
  else if (cc.daysLeft < 14) { score -= 20; issues.push(`Certificate expires in ${cc.daysLeft} days`); }
  else if (cc.daysLeft < 30) { score -= 8; issues.push(`Certificate expires in ${cc.daysLeft} days`); }
  if (p['TLSv1'].supported) { score -= 15; issues.push('Legacy TLS 1.0 is enabled'); }
  if (p['TLSv1.1'].supported) { score -= 12; issues.push('Legacy TLS 1.1 is enabled'); }
  if (p['TLSv1.2'].supported === false && !p['TLSv1.3'].supported) { score -= 35; issues.push('Neither TLS 1.2 nor 1.3 is supported'); }
  if (p['TLSv1.3'].supported === false) { score -= 8; issues.push('TLS 1.3 is not supported'); }
  if (keyType === 'rsa' && kd.modulusLength < 2048) { score -= 25; issues.push(`Weak RSA key (${kd.modulusLength}-bit)`); }
  if (/RC4|3DES|NULL|EXPORT|MD5/i.test(info.cipher?.name || '')) { score -= 20; issues.push('Weak cipher negotiated: ' + info.cipher.name); }
  info.score = Math.max(0, score);
  info.issues = issues;
  return info;
}
