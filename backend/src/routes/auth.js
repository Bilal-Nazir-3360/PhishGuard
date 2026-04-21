const express = require('express');
const bcrypt = require('bcryptjs');
const { signToken, authRequired } = require('../middleware/auth');
const { users } = require('../stores');

const router = express.Router();

function validEmail(e) {
  return typeof e === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
}

router.post('/register', async (req, res) => {
  try {
    const { email, password, name } = req.body || {};
    if (!validEmail(email)) return res.status(400).json({ error: 'Invalid email' });
    if (!password || password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });

    const existing = await users().findByEmail(email);
    if (existing) return res.status(409).json({ error: 'Email already registered' });

    const passwordHash = await bcrypt.hash(password, 10);
    const user = await users().create({ email, name: name || '', passwordHash });
    const token = signToken(user);
    res.json({
      token,
      user: { id: String(user._id || user.id), email: user.email, name: user.name || '' },
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Registration failed' });
  }
});

router.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!validEmail(email) || !password) return res.status(400).json({ error: 'Email and password are required' });

    const user = await users().findByEmail(email);
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });
    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

    const token = signToken(user);
    res.json({
      token,
      user: { id: String(user._id || user.id), email: user.email, name: user.name || '' },
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Login failed' });
  }
});

router.get('/me', authRequired, async (req, res) => {
  res.json({ user: req.user });
});

module.exports = router;
