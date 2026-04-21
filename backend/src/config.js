require('dotenv').config();

module.exports = {
  port: parseInt(process.env.PORT || '5000', 10),
  mlApiUrl: process.env.ML_API_URL || 'http://localhost:8000',
  mongoUri: process.env.MONGO_URI || '',
  jwtSecret: process.env.JWT_SECRET || 'dev-secret-change-me',
  jwtExpiresIn: process.env.JWT_EXPIRES_IN || '7d',
  corsOrigin: process.env.CORS_ORIGIN || '*',
};
