const BASE = '/api';

function tokenHeader() {
  const t = localStorage.getItem('token');
  return t ? { Authorization: `Bearer ${t}` } : {};
}

async function request(path, opts = {}) {
  const res = await fetch(BASE + path, {
    ...opts,
    headers: {
      'Content-Type': 'application/json',
      ...tokenHeader(),
      ...(opts.headers || {}),
    },
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text }; }
  if (!res.ok) {
    const msg = (data && (data.error || data.detail)) || `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return data;
}

export const api = {
  health: () => request('/health'),
  mlHealth: () => request('/ml/health'),
  mlMetrics: () => request('/ml/metrics'),

  register: (body) => request('/auth/register', { method: 'POST', body: JSON.stringify(body) }),
  login: (body) => request('/auth/login', { method: 'POST', body: JSON.stringify(body) }),
  me: () => request('/auth/me'),

  scanUrl: (url) => request('/scan/url', { method: 'POST', body: JSON.stringify({ url }) }),
  scanUrlBatch: (urls) => request('/scan/url/batch', { method: 'POST', body: JSON.stringify({ urls }) }),
  scanEmail: (text, subject) => request('/scan/email', { method: 'POST', body: JSON.stringify({ text, subject }) }),
  scanEmailBatch: (emails) => request('/scan/email/batch', { method: 'POST', body: JSON.stringify({ emails }) }),

  history: (params = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request('/scan/history' + (qs ? `?${qs}` : ''));
  },
  stats: () => request('/scan/stats'),
  deleteHistory: (id) => request(`/scan/history/${id}`, { method: 'DELETE' }),
};
