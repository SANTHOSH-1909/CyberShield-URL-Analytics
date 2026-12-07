import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import routes from './routes.js';
import { initStore } from './store.js';

const app = express();
app.set('trust proxy', 1);
app.use(helmet());
app.use(cors({ origin: (process.env.CLIENT_ORIGIN || 'http://localhost:5173').split(','), exposedHeaders: ['Content-Disposition'] }));
app.use(express.json({ limit: '20kb' }));
app.use('/api', rateLimit({ windowMs: 60_000, limit: 120, standardHeaders: true, legacyHeaders: false }));
app.use('/api', routes);
app.use((err, _req, res, _next) => {
  if (err.code && err.status) return res.status(err.status).json({ error: { code: err.code, message: err.message } });
  console.error(err);
  res.status(500).json({ error: { code: 'INTERNAL', message: process.env.NODE_ENV === 'production' ? 'Unexpected server error.' : `Server error: ${err.message}` } });
});
await initStore().catch((e) => console.warn('[store] MongoDB unavailable, using memory:', e.message));
app.listen(process.env.PORT || 5000, () => console.log(`CyberShield API on :${process.env.PORT || 5000}`));
