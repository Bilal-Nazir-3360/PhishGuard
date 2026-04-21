const express = require('express');
const { authOptional, authRequired } = require('../middleware/auth');
const { scans } = require('../stores');
const ml = require('../mlClient');

const router = express.Router();

function summarize(input, maxLen = 200) {
  if (!input) return '';
  return input.length > maxLen ? input.slice(0, maxLen) + '…' : input;
}

async function recordScan(userId, kind, input, pred) {
  try {
    return await scans().create({
      userId: userId || null,
      kind,
      input: summarize(input, 500),
      label: pred.label,
      isPhishing: pred.is_phishing,
      confidence: pred.confidence,
      probabilityPhishing: pred.probability_phishing,
      details: pred.details,
    });
  } catch (e) {
    console.error('Failed to record scan:', e.message);
    return null;
  }
}

router.post('/url', authOptional, async (req, res) => {
  try {
    const { url } = req.body || {};
    if (!url || typeof url !== 'string') return res.status(400).json({ error: 'url is required' });
    const pred = await ml.predictUrl(url);
    const saved = await recordScan(req.user?.id, 'url', url, pred);
    res.json({ prediction: pred, scanId: saved?._id ? String(saved._id) : null });
  } catch (e) {
    console.error(e.message);
    res.status(502).json({ error: 'ML service error', detail: e.message });
  }
});

router.post('/url/batch', authOptional, async (req, res) => {
  try {
    const { urls } = req.body || {};
    if (!Array.isArray(urls) || urls.length === 0) return res.status(400).json({ error: 'urls[] required' });
    const { results } = await ml.predictUrlBatch(urls);
    for (let i = 0; i < results.length; i++) {
      if (!results[i].error) await recordScan(req.user?.id, 'url', urls[i], results[i]);
    }
    res.json({ results });
  } catch (e) {
    res.status(502).json({ error: 'ML service error', detail: e.message });
  }
});

router.post('/email', authOptional, async (req, res) => {
  try {
    const { text, subject } = req.body || {};
    if (!text || typeof text !== 'string') return res.status(400).json({ error: 'text is required' });
    const pred = await ml.predictEmail(text, subject);
    const saved = await recordScan(req.user?.id, 'email', text, pred);
    res.json({ prediction: pred, scanId: saved?._id ? String(saved._id) : null });
  } catch (e) {
    res.status(502).json({ error: 'ML service error', detail: e.message });
  }
});

router.post('/email/batch', authOptional, async (req, res) => {
  try {
    const { emails } = req.body || {};
    if (!Array.isArray(emails) || emails.length === 0) return res.status(400).json({ error: 'emails[] required' });
    const { results } = await ml.predictEmailBatch(emails);
    for (let i = 0; i < results.length; i++) {
      if (!results[i].error) await recordScan(req.user?.id, 'email', emails[i], results[i]);
    }
    res.json({ results });
  } catch (e) {
    res.status(502).json({ error: 'ML service error', detail: e.message });
  }
});

router.get('/history', authRequired, async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit || '50', 10), 200);
  const kind = req.query.kind;
  const items = await scans().listByUser(req.user.id, { limit, kind });
  res.json({ items });
});

router.get('/stats', authRequired, async (req, res) => {
  const stats = await scans().statsByUser(req.user.id);
  res.json(stats);
});

router.delete('/history/:id', authRequired, async (req, res) => {
  const ok = await scans().deleteById(req.user.id, req.params.id);
  res.json({ deleted: ok });
});

module.exports = router;
