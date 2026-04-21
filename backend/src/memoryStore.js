const crypto = require('crypto');

const users = new Map();
const scans = new Map();

function _id() {
  return crypto.randomBytes(12).toString('hex');
}

const usersStore = {
  async findByEmail(email) {
    for (const u of users.values()) {
      if (u.email.toLowerCase() === email.toLowerCase()) return u;
    }
    return null;
  },
  async findById(id) {
    return users.get(id) || null;
  },
  async create({ email, name, passwordHash }) {
    const id = _id();
    const user = {
      _id: id,
      id,
      email: email.toLowerCase(),
      name: name || '',
      passwordHash,
      createdAt: new Date(),
    };
    users.set(id, user);
    return user;
  },
};

const scansStore = {
  async create(doc) {
    const id = _id();
    const record = { _id: id, id, ...doc, createdAt: new Date() };
    scans.set(id, record);
    return record;
  },
  async listByUser(userId, { limit = 50, kind } = {}) {
    const items = [];
    for (const s of scans.values()) {
      if (userId && String(s.userId) !== String(userId)) continue;
      if (kind && s.kind !== kind) continue;
      items.push(s);
    }
    items.sort((a, b) => b.createdAt - a.createdAt);
    return items.slice(0, limit);
  },
  async deleteById(userId, id) {
    const s = scans.get(id);
    if (!s) return false;
    if (userId && String(s.userId) !== String(userId)) return false;
    scans.delete(id);
    return true;
  },
  async statsByUser(userId) {
    let total = 0, phishing = 0, suspicious = 0, safe = 0;
    for (const s of scans.values()) {
      if (userId && String(s.userId) !== String(userId)) continue;
      total++;
      if (s.label === 'phishing') phishing++;
      else if (s.label === 'suspicious') suspicious++;
      else if (s.label === 'safe') safe++;
    }
    return { total, phishing, suspicious, safe };
  },
};

module.exports = { usersStore, scansStore };
