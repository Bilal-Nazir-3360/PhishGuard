const { isMongoConnected } = require('./db');
const User = require('./models/User');
const Scan = require('./models/Scan');
const { usersStore: memUsers, scansStore: memScans } = require('./memoryStore');

const mongoUsers = {
  findByEmail: (email) => User.findOne({ email: email.toLowerCase() }).lean(),
  findById: (id) => User.findById(id).lean(),
  create: ({ email, name, passwordHash }) =>
    User.create({ email: email.toLowerCase(), name, passwordHash }).then((d) => d.toObject()),
};

const mongoScans = {
  create: (doc) => Scan.create(doc).then((d) => d.toObject()),
  listByUser: async (userId, { limit = 50, kind } = {}) => {
    const q = { userId };
    if (kind) q.kind = kind;
    return Scan.find(q).sort({ createdAt: -1 }).limit(limit).lean();
  },
  deleteById: async (userId, id) => {
    const res = await Scan.deleteOne({ _id: id, userId });
    return res.deletedCount > 0;
  },
  statsByUser: async (userId) => {
    const agg = await Scan.aggregate([
      { $match: { userId: userId } },
      { $group: { _id: '$label', count: { $sum: 1 } } },
    ]);
    const out = { total: 0, phishing: 0, suspicious: 0, safe: 0 };
    for (const r of agg) {
      out.total += r.count;
      if (r._id === 'phishing') out.phishing = r.count;
      else if (r._id === 'suspicious') out.suspicious = r.count;
      else if (r._id === 'safe') out.safe = r.count;
    }
    return out;
  },
};

function users() {
  return isMongoConnected() ? mongoUsers : memUsers;
}

function scans() {
  return isMongoConnected() ? mongoScans : memScans;
}

module.exports = { users, scans };
