# Phishing Detection — Frontend (React + Vite + Tailwind)

The React web dashboard for PhishGuard. Uses Vite's dev proxy to forward
`/api/*` calls to the Node backend (default `http://localhost:5000`).

## Run

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:5173

## Structure

- `src/pages/` — Home dashboard, URL Scanner, Email Scanner, History, Login, Register
- `src/components/` — Layout, RiskBadge, ConfidenceGauge, HighlightedText, HighlightedUrl
- `src/context/AuthContext.jsx` — JWT auth context backed by `localStorage`
- `src/lib/api.js` — Typed wrapper around the backend REST API

## Configuration

The backend proxy target can be overridden with `VITE_BACKEND_URL` (see
`.env.example`).
