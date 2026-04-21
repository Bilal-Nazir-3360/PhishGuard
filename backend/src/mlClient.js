const axios = require('axios');
const config = require('./config');

const client = axios.create({
  baseURL: config.mlApiUrl,
  timeout: 30000,
});

async function predictUrl(url) {
  const { data } = await client.post('/predict/url', { url });
  return data;
}

async function predictUrlBatch(urls) {
  const { data } = await client.post('/predict/url/batch', { urls });
  return data;
}

async function predictEmail(text, subject) {
  const { data } = await client.post('/predict/email', { text, subject });
  return data;
}

async function predictEmailBatch(emails) {
  const { data } = await client.post('/predict/email/batch', { emails });
  return data;
}

async function mlHealth() {
  const { data } = await client.get('/health');
  return data;
}

async function mlMetrics() {
  const { data } = await client.get('/metrics');
  return data;
}

module.exports = {
  predictUrl,
  predictUrlBatch,
  predictEmail,
  predictEmailBatch,
  mlHealth,
  mlMetrics,
};
