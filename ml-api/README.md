# Phishing Detection ML API

FastAPI service exposing two ML models:

- **URL classifier** — RandomForest on lexical / structural URL features.
- **Email classifier** — TF-IDF (1–2 grams) + Logistic Regression.

Both models are trained automatically on first start using the embedded
dataset in `app/datasets.py`. You can override with your own data by placing:

- `data/urls.csv`   with columns `url,label` (0 safe, 1 phishing)
- `data/emails.csv` with columns `text,label` (0 safe, 1 phishing)

## Run

```bash
cd ml-api
python -m venv .venv
. .venv/Scripts/activate   # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python run.py
```

The service listens on `http://localhost:8000`. See `/docs` for the full
OpenAPI UI.

## Endpoints

| Method | Path                  | Purpose                              |
|--------|-----------------------|--------------------------------------|
| GET    | `/health`             | Service + model readiness            |
| GET    | `/metrics`            | Training metrics for both models     |
| POST   | `/predict/url`        | Classify a single URL                |
| POST   | `/predict/url/batch`  | Classify many URLs                   |
| POST   | `/predict/email`      | Classify a single email body         |
| POST   | `/predict/email/batch`| Classify many emails                 |
| POST   | `/retrain`            | Force re-training of both models     |

## Environment

- `FORCE_RETRAIN=1` — retrain from scratch on start
- `HOST`, `PORT`   — bind address (defaults `0.0.0.0:8000`)
