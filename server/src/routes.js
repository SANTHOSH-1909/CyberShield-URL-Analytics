import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { runScan } from './scanners/index.js';
import { analyzeWithGemini } from './ai/geminiAnalyzer.js';
import { renderPdf } from './reports/pdfGenerator.js';
import { saveScan, getScan, updateScan, listScans } from './store.js';
import { ScanError } from './utils/target.js';

const r = Router();
const lim = (limit) => rateLimit({ windowMs: 60_000, limit, standardHeaders: true, legacyHeaders: false, message: { error: { code: 'RATE_LIMIT', message: 'Too many requests. Please wait a minute.' } } });

r.post('/scan', lim(10), async (req, res, next) => {
  try {
    const scan = await runScan(req.body?.url, { embedOrigin: typeof req.body?.embedOrigin === 'string' ? req.body.embedOrigin : undefined });
    await saveScan(scan);
    res.json(scan);
  } catch (e) { next(e); }
});

const need = async (id) => { const s = await getScan(id); if (!s) throw new ScanError('Scan not found.', 'NOT_FOUND', 404); return s; };

r.get('/scan/:id', async (req, res, next) => { try { res.json(await need(req.params.id)); } catch (e) { next(e); } });

r.post('/scan/:id/ai', lim(10), async (req, res, next) => {
  try {
    const scan = await need(req.params.id);
    if (scan.ai?.status === 'ok' && !req.query.force) return res.json(scan.ai);
    const ai = await analyzeWithGemini(scan);
    await updateScan(scan.id, { ai });
    res.json(ai);
  } catch (e) { next(e); }
});

r.get('/scan/:id/pdf', lim(20), async (req, res, next) => {
  try {
    const scan = await need(req.params.id);
    if (!scan.ai) {
      const ai = await Promise.race([analyzeWithGemini(scan), new Promise((ok) => setTimeout(() => ok(null), 20000))]);
      if (ai) { scan.ai = ai; await updateScan(scan.id, { ai }); }
    }
    const pdf = await renderPdf(scan);
    res.set({ 'Content-Type': 'application/pdf', 'Content-Disposition': `attachment; filename="cybershield-${scan.host}-${scan.createdAt.slice(0, 10)}.pdf"` });
    res.send(pdf);
  } catch (e) { next(e); }
});

r.get('/scans', async (_req, res, next) => { try { res.json(await listScans()); } catch (e) { next(e); } });

r.get('/stats', async (_req, res, next) => {
  try {
    const all = await listScans(1000);
    const byRisk = { Low: 0, Medium: 0, High: 0, Critical: 0 }; const tech = {};
    all.forEach((s) => { byRisk[s.risk]++; s.techs.forEach((t) => { tech[t] = (tech[t] || 0) + 1; }); });
    res.json({ total: all.length, byRisk, avgScore: all.length ? Math.round(all.reduce((a, s) => a + s.overall, 0) / all.length) : 0,
      topTech: Object.entries(tech).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([name, count]) => ({ name, count })),
      timeline: all.slice(0, 30).reverse().map((s) => ({ at: s.createdAt, score: s.overall, host: s.host })) });
  } catch (e) { next(e); }
});
export default r;
