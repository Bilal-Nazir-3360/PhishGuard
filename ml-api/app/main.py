"""FastAPI entrypoint for the phishing detection ML service."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .models import (
    load_metrics,
    load_or_train_email_model,
    load_or_train_url_model,
    print_metrics_table,
    train_email_model,
    train_url_model,
)
from .predictors import predict_email, predict_url
from .url_features import InvalidURLError


logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("phish-ml")


class AppState:
    url_model = None
    email_model = None
    url_report = None
    email_report = None
    metrics = None


state = AppState()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    log.info("Loading / training URL model...")
    state.url_model, state.url_report = load_or_train_url_model()
    log.info("URL model ready. %s", state.url_report)

    log.info("Loading / training Email model...")
    state.email_model, state.email_report = load_or_train_email_model()
    log.info("Email model ready. %s", state.email_report)
    state.metrics = load_metrics()
    print_metrics_table(state.metrics)

    yield


app = FastAPI(
    title="Phishing Detection ML API",
    description=(
        "AI-powered phishing detection for URLs and emails. Provides confidence "
        "scores, highlighted suspicious words/phrases, and top contributing "
        "features for each prediction."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class URLRequest(BaseModel):
    url: str = Field(..., min_length=1, description="URL to classify")


class URLBatchRequest(BaseModel):
    urls: List[str] = Field(..., min_length=1)


class EmailRequest(BaseModel):
    text: str = Field(..., min_length=1, description="Raw email text / HTML")
    subject: Optional[str] = Field(default=None)


class EmailBatchRequest(BaseModel):
    emails: List[str] = Field(..., min_length=1)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "url_model_loaded": state.url_model is not None,
        "email_model_loaded": state.email_model is not None,
    }


@app.get("/metrics")
def metrics():
    return state.metrics or load_metrics()


@app.post("/predict/url")
def predict_url_route(req: URLRequest):
    try:
        pred = predict_url(req.url, state.url_model)
    except InvalidURLError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return pred.__dict__


@app.post("/predict/url/batch")
def predict_url_batch_route(req: URLBatchRequest):
    results = []
    for u in req.urls:
        try:
            results.append(predict_url(u, state.url_model).__dict__)
        except ValueError as e:
            results.append({"error": str(e), "url": u})
    return {"results": results}


@app.post("/predict/email")
def predict_email_route(req: EmailRequest):
    combined = f"{req.subject}\n{req.text}" if req.subject else req.text
    try:
        pred = predict_email(combined, state.email_model, state.url_model)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return pred.__dict__


@app.post("/predict/email/batch")
def predict_email_batch_route(req: EmailBatchRequest):
    results = []
    for t in req.emails:
        try:
            results.append(predict_email(t, state.email_model, state.url_model).__dict__)
        except ValueError as e:
            results.append({"error": str(e)})
    return {"results": results}


@app.post("/retrain")
def retrain():
    state.url_model, url_rep = train_url_model()
    state.email_model, email_rep = train_email_model()
    state.url_report = url_rep.as_dict()
    state.email_report = email_rep.as_dict()
    state.metrics = load_metrics()
    print_metrics_table(state.metrics)
    return {"url": state.url_report, "email": state.email_report}
