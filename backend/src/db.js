const mongoose = require('mongoose');
const config = require('./config');

let mongoConnected = false;

async function connectMongo() {
  if (!config.mongoUri) {
    console.warn('[db] MONGO_URI not set — running with in-memory store (scan history is not persistent).');
    return false;
  }
  try {
    await mongoose.connect(config.mongoUri, { serverSelectionTimeoutMS: 5000 });
    mongoConnected = true;
    console.log('[db] Connected to MongoDB');
    return true;
  } catch (err) {
    console.error('[db] MongoDB connection failed, falling back to in-memory store:', err.message);
    mongoConnected = false;
    return false;
  }
}

function isMongoConnected() {
  return mongoConnected;
}

module.exports = { connectMongo, isMongoConnected };
