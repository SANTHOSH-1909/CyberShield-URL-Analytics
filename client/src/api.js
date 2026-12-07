async function call(path, opts) {
  let res;
  try { res = await fetch('/api' + path, opts); } catch { throw new Error('Cannot reach the CyberShield server. Is it running?'); }
  if (!res.ok) {
    const j = await res.json().catch(() => null);
    throw new Error(j?.error?.message || `Request failed (${res.status})`);
  }
  return res;
}
const json = (b) => ({ method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) });
export const api = {
  scan: async (url) => (await call('/scan', json({ url, embedOrigin: window.location.origin }))).json(),
  ai: async (id, force) => (await call(`/scan/${id}/ai${force ? '?force=1' : ''}`, { method: 'POST' })).json(),
  get: async (id) => (await call(`/scan/${id}`)).json(),
  list: async () => (await call('/scans')).json(),
  stats: async () => (await call('/stats')).json(),
  pdf: async (id, host) => {
    const blob = await (await call(`/scan/${id}/pdf`)).blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = `cybershield-${host}.pdf`; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  },
};
