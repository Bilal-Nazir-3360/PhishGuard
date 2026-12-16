# Phishing Detection ML API

FastAPI service exposing two ML models:

- **URL classifier** — RandomForest on lexical / structural URL features.
- **Email classifier** — TF-IDF (1–2 grams) + Logistic Regression.

Both models use their CSV dataset when present and fall back to the embedded
dataset in `app/datasets.py` only when the corresponding CSV is missing:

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

## URL rules and reputation

URL predictions combine the ML score with rule findings and a local reputation
list. Generate `data/reputation_top100k.txt` from `data/raw/top-1m.csv` while
working from the `ml-api` directory:

```powershell
python scripts\build_reputation.py
```

The URL prediction response keeps `probability_phishing` as the final fused
percentage and adds `ml_probability_phishing`, `rules`, and `reputable` under
`details`. Run the focused tests from the same directory (install pytest if
needed):

```powershell
python -m pip install pytest
python -m pytest -q tests\test_url_rules.py
```

## Email analysis

`POST /predict/email` accepts a raw email in its existing `text` field. Header,
attachment, HTML-link, and plain-text-link analysis is offline; embedded links
are analyzed but never opened. Email risk fusion also accounts for short-message
uncertainty and discounts the ML score only for authenticated senders on
reputable domains when every link is safe and no findings are present. The
response includes `details.short_text` for messages under 40 cleaned words.
Run all tests from the `ml-api` directory:

```powershell
python -m pytest -q
```

For example, send a raw message saved as `sample.eml` to a locally running API:

```powershell
$rawEmail = Get-Content .\sample.eml -Raw
Invoke-RestMethod -Method Post -Uri http://localhost:8000/predict/email `
  -ContentType 'application/json' `
  -Body (@{ text = $rawEmail } | ConvertTo-Json -Depth 4)
```

## Training and evaluation

The URL model uses a group-shuffled 80/20 split by registered domain, preventing
the same domain from appearing in both train and test sets. The email model uses
a stratified random 80/20 split of the combined email CSV. Both classifiers use
sigmoid-calibrated probabilities with five-fold cross-validation.

Email text is normalized by the same cleaner during training and prediction:
HTML, punctuation, and matching email date/time strings are removed, text is
lowercased, and whitespace is collapsed. Evaluation results (accuracy,
precision, recall, F1, false-positive rate, ROC-AUC, confusion matrix, and
sample counts) are written to `models/metrics.json` and returned by `GET /metrics`.
The email metrics are same-source results from one combined dataset, not a
cross-dataset evaluation; its labels include spam and fraud.

To retrain while the API is running, from `ml-api` run:

```powershell
Invoke-RestMethod -Method Post -Uri http://localhost:8000/retrain
```

Alternatively, set `FORCE_RETRAIN=1` before starting `python run.py`.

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
