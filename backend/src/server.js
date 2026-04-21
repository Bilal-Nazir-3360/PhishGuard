const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const rateLimit = require('express-rate-limit');

const config = require('./config');
const { connectMongo } = require('./db');

const authRoutes = require('./routes/auth');
const scanRoutes = require('./routes/scan');
const mlRoutes = require('./routes/ml');

const app = express();

app.use(helmet());
app.use(cors({ origin: config.corsOrigin === '*' ? true : config.corsOrigin.split(',') }));
app.use(express.json({ limit: '1mb' }));
app.use(morgan('dev'));

const scanLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
});

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'phish-backend', version: '1.0.0' });
});

app.use('/api/auth', authRoutes);
app.use('/api/scan', scanLimiter, scanRoutes);
app.use('/api/ml', mlRoutes);

app.use((err, _req, res, _next) => {
  console.error('[unhandled]', err);
  res.status(500).json({ error: 'Internal server error' });
});

(async function start() {
  await connectMongo();
  app.listen(config.port, () => {
    console.log(`[server] Phish backend listening on http://localhost:${config.port}`);
    console.log(`[server] ML API  -> ${config.mlApiUrl}`);
    console.log(`[server] CORS    -> ${config.corsOrigin}`);
  });
})();
