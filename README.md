# PhishGuard — AI-Powered Phishing URL & Email Detection System

> 7th Semester Information Security Project
> Hybrid ML + NLP system with suspicious-word highlighting and confidence scoring.

PhishGuard is a full-stack application that classifies URLs and emails as
**phishing**, **suspicious**, or **safe**, highlights the risky phrases or
tokens that drove the decision, and shows a confidence score (0–100%) for
every prediction.

```
┌────────────────────────┐      ┌────────────────────────┐      ┌────────────────────────┐
│    React Frontend      │ ───▶ │   Node.js + Express    │ ───▶ │   Python FastAPI ML    │
│   URL/email input      │      │   auth, history,       │      │   URL RandomForest     │
│   highlight + gauge    │      │   MongoDB / in-mem     │      │   Email TF-IDF + LR    │
└────────────────────────┘      └────────────────────────┘      └────────────────────────┘
       :5173                            :5000                            :8000
```

## Features

- **URL Phishing Detection** (RandomForest on 24 lexical/structural features)
  — URL length, dots/hyphens/slashes, suspicious tokens (`login`, `verify`,
  `account`...), entropy, IP address hosts, punycode, shorteners, HTTPS,
  subdomain depth, digit ratio, and more.
- **Email Phishing Detection** (TF-IDF 1–2 grams → Logistic Regression with
  class balancing) that supports plain-text **and** HTML emails.
- **Suspicious Word Highlighting** for both URLs and email bodies.
- **Confidence Scoring** — every prediction shows the probability of phishing
  and the confidence in the predicted class.
- **Explainability** — top contributing URL features and top phishing-weighted
  email terms per scan.
- **Scan history & per-user stats** (requires login; works in-memory if
  MongoDB is not configured).
- **Modern UI** — React + TailwindCSS, responsive, gradient hero, animated
  confidence gauge, color-coded risk badges.
- **Batch scanning** endpoints for lists of URLs / emails.

## Repository Layout

```
IS-project/
├── ml-api/        # Python FastAPI ML service (URL + email classifiers)
├── backend/       # Node.js + Express API gateway (auth, history, proxy)
├── frontend/      # React + Vite + Tailwind dashboard
└── README.md
```

Each sub-folder has its own README with details.

---

## Quick Start (3 terminals)

**Prerequisites**: Python 3.10+, Node.js 18+, npm. MongoDB is **optional**.

### 1) Start the ML API

```powershell
cd ml-api
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python run.py
```

The first launch trains both models from `ml-api/data/*.csv` when present,
falling back to the embedded datasets only when those CSVs are missing. Models
and evaluation metrics are cached to `ml-api/models/`. Subsequent starts reuse
the artifacts. Set `FORCE_RETRAIN=1` to retrain. ML API runs on
`http://localhost:8000` (Swagger at `/docs`).

### 2) Start the Backend

```powershell
cd backend
copy .env.example .env        # edit values if needed
npm install
npm start
```

Backend listens on `http://localhost:5000`. If `MONGO_URI` is not set it
uses an in-memory store — perfect for demos.

### 3) Start the Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open **http://localhost:5173**.

---

## Using Your Own Datasets

Drop CSV files into `ml-api/data/` and the trainer prefers them on next
(re)training:

- `ml-api/data/urls.csv`   — columns: `url,label`   (label: 0 safe, 1 phishing)
- `ml-api/data/emails.csv` — columns: `text,label`  (label: 0 safe, 1 phishing)

Then either delete `ml-api/models/*.joblib` and restart, or call
`POST http://localhost:8000/retrain`.

Recommended public sources:
- PhishTank, UCI Phishing URLs Dataset, Kaggle Phishing URL datasets
- Kaggle Phishing Email datasets, Enron Email Corpus (for legitimate emails)

---

## Environment Variables

### Backend (`backend/.env`)

| Var            | Purpose                                       | Default                  |
|----------------|-----------------------------------------------|--------------------------|
| `PORT`         | HTTP port                                     | `5000`                   |
| `ML_API_URL`   | Where the Python ML service is running        | `http://localhost:8000`  |
| `MONGO_URI`    | Optional Mongo connection string              | *(empty → in-memory)*    |
| `JWT_SECRET`   | Secret for signing auth tokens                | `dev-secret-change-me`   |
| `JWT_EXPIRES_IN` | Token lifetime                              | `7d`                     |
| `CORS_ORIGIN`  | Allowed frontend origin(s), comma-separated   | `http://localhost:5173`  |

### Frontend (`frontend/.env`)

| Var                 | Purpose                          | Default                  |
|---------------------|----------------------------------|--------------------------|
| `VITE_BACKEND_URL`  | Proxy target for `/api/*` calls  | `http://localhost:5000`  |

---

## Key REST Endpoints

### Backend (user-facing)

```
POST  /api/auth/register        { email, password, name? }
POST  /api/auth/login           { email, password }
GET   /api/auth/me              (Bearer token)

POST  /api/scan/url             { url }
POST  /api/scan/url/batch       { urls: [...] }
POST  /api/scan/email           { text, subject? }
POST  /api/scan/email/batch     { emails: [...] }

GET   /api/scan/history?kind=url|email&limit=50   (auth)
GET   /api/scan/stats                              (auth)
DELETE /api/scan/history/:id                       (auth)

GET   /api/ml/health
GET   /api/ml/metrics
```

### ML API (internal)

```
POST  /predict/url              { url }
POST  /predict/url/batch        { urls: [...] }
POST  /predict/email            { text, subject? }
POST  /predict/email/batch      { emails: [...] }
POST  /retrain
GET   /metrics
GET   /health
```

### Sample response (URL)

```json
{
  "prediction": {
    "label": "phishing",
    "is_phishing": true,
    "confidence": 96.42,
    "probability_phishing": 96.42,
    "details": {
      "url": "http://secure-paypal.com.verify-login.ru/account/update",
      "suspicious_tokens": ["login", "verify", "account", "update", "paypal"],
      "top_features": [
        { "feature": "suspicious_token_count", "importance": 0.21, "value": 5 },
        { "feature": "num_dots",              "importance": 0.14, "value": 4 },
        { "feature": "url_length",            "importance": 0.11, "value": 58 }
      ],
      "recommendation": "High risk detected. Do NOT click..."
    }
  },
  "scanId": "6657..."
}
```

---

## How It Works (Methodology)

1. **Dataset** — Uses `ml-api/data/urls.csv` and `emails.csv` when present, with
   an embedded, curated mini-dataset as the fallback.
2. **URL Features** — `app/url_features.py` extracts 24 numeric features per
   URL: lexical counts, suspicious token presence, IP host, HTTPS, shortener,
   entropy, subdomain depth, etc.
3. **URL Model** — RandomForestClassifier (300 trees, class-balanced) with
   sigmoid calibration. Evaluation uses an 80/20 GroupShuffleSplit by
   registered domain; `feature_importances_` supports explanations.
4. **Email Preprocessing** — `app/email_features.py` strips HTML, removes
   punctuation and email date/time strings, lowercases, and collapses
   whitespace. The same `clean_email_text` function is used for training and
   prediction.
5. **Email Model** — TF-IDF (1–2 grams, sublinear TF) piped into a
   class-balanced Logistic Regression with sigmoid calibration. Positive
   coefficients on active tokens surface phishing-leaning terms per message.
6. **Suspicious Highlighting** — A curated keyword/phrase dictionary is
   scanned on the cleaned text and returned as character spans, which the
   React UI renders as inline `<mark>` elements. The URL scanner uses the
   same approach on the raw URL string.
7. **Risk Thresholds** — `p >= 0.75` → phishing, `0.45 ≤ p < 0.75` →
   suspicious, else → safe.
8. **Persistence** — Scans are written to MongoDB (if configured) or an
   in-memory store. Auth uses bcrypt + JWT. Model evaluation metrics are saved
   to `ml-api/models/metrics.json`; email metrics are a random same-source
   split, not a cross-dataset result.

---

## Evaluation

Call `GET /api/ml/metrics` (or `http://localhost:8000/metrics` directly) to
see accuracy, precision, recall, F1, false-positive rate, ROC-AUC, confusion
matrix, and sample sizes saved from the held-out split. URL evaluation splits
by registered domain; email evaluation is a random same-source split of the
combined dataset, not a cross-dataset result.

---

## Security Notes

- JWT tokens stored in `localStorage` (OK for the project scope; for
  production consider HTTP-only cookies).
- `helmet`, CORS allow-list and per-route rate limiting are enabled on the
  backend.
- Passwords hashed with bcrypt (cost 10).
- Rotate `JWT_SECRET` before any real deployment.

---

## Project Timeline Mapping (per the proposal)

| Week | Deliverable                         | Where it lives                              |
|------|--------------------------------------|---------------------------------------------|
| 1    | Dataset collection & preprocessing  | `ml-api/app/datasets.py`, `data_loader.py`  |
| 2    | URL feature extraction + model      | `ml-api/app/url_features.py`, `models.py`   |
| 3    | Email NLP preprocessing + model     | `ml-api/app/email_features.py`, `models.py` |
| 4    | Python ML API                       | `ml-api/app/main.py`                        |
| 5    | React frontend                      | `frontend/`                                 |
| 6    | Node backend integration            | `backend/`                                  |
| 7    | Testing & evaluation                | `/metrics` endpoint                         |
| 8    | Report preparation & submission     | This README                                 |

---

## License

Educational use. Feel free to adapt for your own Information Security
coursework.
