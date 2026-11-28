import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { pathToFileURL } from 'node:url';
import { ENV } from './config/env';
import { initDatabase } from './config/db';
import { apiLimiter } from './middleware/rateLimiter';
import { errorHandler } from './middleware/errorHandler';

import authRoutes from './routes/auth';
import targetRoutes from './routes/targets';
import scanRoutes from './routes/scans';
import findingRoutes from './routes/findings';
import evidenceRoutes from './routes/evidence';
import incidentRoutes from './routes/incidents';
import analyticsRoutes from './routes/analytics';
import aiRoutes from './routes/ai';
import reportRoutes from './routes/reports';
import notificationRoutes from './routes/notifications';
import auditLogRoutes from './routes/auditLogs';

const app = express();
const isVercelRuntime = Boolean(process.env.VERCEL);
const isDirectExecution = process.argv[1] ? import.meta.url === pathToFileURL(process.argv[1]).href : false;

app.disable('x-powered-by');

// Secure HTTP Headers via Helmet
app.use(
  helmet({
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false,
    crossOriginResourcePolicy: { policy: 'cross-origin' },
    frameguard: { action: 'deny' },
    noSniff: true,
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' }
  })
);

// CORS Configuration
const allowedOrigins = ENV.CORS_ORIGIN.split(',').map((o) => o.trim()).filter(Boolean);
const extraDevOrigins = [
  'http://127.0.0.1:5173',
  'http://127.0.0.1:5174',
  'http://0.0.0.0:5173',
  'http://0.0.0.0:5174'
];

const isAllowedOrigin = (origin: string | undefined): boolean => {
  const normalizedOrigin = origin?.replace(/\/$/, '');
  if (!normalizedOrigin) {
    return true;
  }

  if (allowedOrigins.includes(normalizedOrigin) || allowedOrigins.includes('*')) {
    return true;
  }

  if (extraDevOrigins.includes(normalizedOrigin)) {
    return true;
  }

  if (isVercelRuntime && /^https:\/\/.*\.vercel\.app$/i.test(normalizedOrigin)) {
    return true;
  }

  if (process.env.VERCEL_URL && normalizedOrigin === `https://${process.env.VERCEL_URL}`) {
    return true;
  }

  return false;
};

app.use(
  cors({
    origin: (origin, callback) => {
      if (isAllowedOrigin(origin)) {
        callback(null, true);
        return;
      }

      callback(new Error('Origin not allowed by CORS policy'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
    maxAge: 600
  })
);

// Body Parsers
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// Apply general API rate limiting
app.use('/api/', apiLimiter);

// Health check endpoint
app.get('/api/health', (req, res) => {
  res.json({
    status: 'healthy',
    service: 'SentinelAI Express Security Assessment Engine',
    timestamp: new Date().toISOString(),
    database: 'SQLite (Connected)',
    nodeVersion: process.version
  });
});

// Proxy /api/predict-risk to SentinelAI Python FastAPI ML Service
app.post('/api/predict-risk', async (req, res) => {
  try {
    const pythonUrl = process.env.PYTHON_BACKEND_URL || 'http://127.0.0.1:8000';
    const response = await fetch(`${pythonUrl}/api/predict-risk`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req.body)
    });
    const data = await response.json();
    res.status(response.status).json(data);
  } catch (err: any) {
    res.status(502).json({
      success: false,
      message: 'Failed to communicate with SentinelAI Python ML service: ' + (err.message || String(err))
    });
  }
});

// Mount Routes
app.use('/api/auth', authRoutes);
app.use('/api/targets', targetRoutes);
app.use('/api/scans', scanRoutes);
app.use('/api/findings', findingRoutes);
app.use('/api/evidence', evidenceRoutes);
app.use('/api/incidents', incidentRoutes);
app.use('/api/analytics', analyticsRoutes);
app.use('/api/ai', aiRoutes);
app.use('/api/reports', reportRoutes);
app.use('/api/notifications', notificationRoutes);
app.use('/api/audit-logs', auditLogRoutes);

// Centralized Error Handling
app.use(errorHandler);

export const initializeApp = async () => {
  await initDatabase();
  return app;
};

// Initialize Database & Start Server
const startServer = async () => {
  try {
    await initializeApp();
    app.listen(ENV.PORT, () => {
      console.log(`=======================================================`);
      console.log(`🛡️  SentinelAI Security Engine listening on port ${ENV.PORT}`);
      console.log(`   Health check: http://localhost:${ENV.PORT}/api/health`);
      console.log(`   Environment:  ${ENV.NODE_ENV}`);
      console.log(`=======================================================`);
    });
  } catch (err: any) {
    console.error('[Startup Error] Failed to initialize SentinelAI backend:', err);
    process.exit(1);
  }
};

if (isDirectExecution) {
  startServer();
}

export default app;
