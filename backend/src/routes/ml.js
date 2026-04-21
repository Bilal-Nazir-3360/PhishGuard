const express = require('express');
const ml = require('../mlClient');

const router = express.Router();

router.get('/health', async (_req, res) => {
  try {
    res.json(await ml.mlHealth());
  } catch (e) {
    res.status(502).json({ error: 'ML service unreachable', detail: e.message });
  }
});

router.get('/metrics', async (_req, res) => {
  try {
    res.json(await ml.mlMetrics());
  } catch (e) {
    res.status(502).json({ error: 'ML service unreachable', detail: e.message });
  }
});

module.exports = router;
