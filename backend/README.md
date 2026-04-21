# Phishing Detection — Backend (Node + Express)

API gateway that sits between the React frontend and the Python ML service.

## Features

- JWT-based authentication (register / login / `me`)
- Proxy + history for URL and Email phishing scans
- Scan history and statistics per user
- MongoDB persistence (**optional** — falls back to an in-memory store if
  `MONGO_URI` is not set, ideal for development)
- Security hardening: Helmet, CORS, rate limiting

## Run

```bash
cd backend
cp .env.example .env   # edit values if needed
npm install
npm run dev            # nodemon, or: npm start
```

The server listens on `http://localhost:5000` by default.

## Routes

```
GET    /api/health
GET    /api/ml/health
GET    /api/ml/metrics

POST   /api/auth/register        { email, password, name? }
POST   /api/auth/login           { email, password }
GET    /api/auth/me              (Bearer token)

POST   /api/scan/url             { url }
POST   /api/scan/url/batch       { urls: [..] }
POST   /api/scan/email           { text, subject? }
POST   /api/scan/email/batch     { emails: [..] }

GET    /api/scan/history?limit=50&kind=url|email   (auth)
GET    /api/scan/stats                              (auth)
DELETE /api/scan/history/:id                        (auth)
```
