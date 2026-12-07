let Model = null;
const mem = new Map();

export async function initStore() {
  if (!process.env.MONGO_URI) return console.log('[store] MONGO_URI not set — using in-memory history');
  const mongoose = (await import('mongoose')).default;
  await mongoose.connect(process.env.MONGO_URI);
  Model = mongoose.model('CyberShieldScan', new mongoose.Schema({ id: { type: String, unique: true, index: true }, data: mongoose.Schema.Types.Mixed }, { timestamps: true, collection: 'cybershield_scans_v2' }));
  console.log('[store] MongoDB connected');
}
export async function saveScan(scan) {
  if (Model) return Model.create({ id: scan.id, data: scan });
  mem.set(scan.id, scan);
  if (mem.size > 500) mem.delete(mem.keys().next().value);
}
export async function getScan(id) {
  if (Model) return (await Model.findOne({ id }).lean())?.data || null;
  return mem.get(id) || null;
}
export async function updateScan(id, patch) {
  if (Model) return Model.updateOne({ id }, { $set: Object.fromEntries(Object.entries(patch).map(([k, v]) => ['data.' + k, v])) });
  Object.assign(mem.get(id) || {}, patch);
}
export const summary = (s) => (!s?.scores ? null : {
  id: s.id, url: s.finalUrl, host: s.host, createdAt: s.createdAt, overall: s.scores.overall, risk: s.risk, grade: s.grade,
  techs: (s.technologies || []).map((t) => t.name), counts: (s.findings || []).reduce((a, f) => ((a[f.severity] = (a[f.severity] || 0) + 1), a), {}),
});
export async function listScans(limit = 300) {
  const rows = Model ? (await Model.find().sort({ createdAt: -1 }).limit(limit).lean()).map((d) => d.data) : [...mem.values()].reverse().slice(0, limit);
  return rows.map((r) => { try { return summary(r); } catch { return null; } }).filter(Boolean);
}
