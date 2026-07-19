import json
import os
from typing import List

import joblib
import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from feature_extractor import (
    extract_url_features,
    generate_reasons,
    calculate_risk_score,
    get_risk_level,
)


MODEL_PATH = "model/phishing_model.pkl"
FEATURE_COLUMNS_PATH = "model/feature_columns.pkl"
METRICS_PATH = "model/model_metrics.json"


app = FastAPI(
    title="PhishShield AI Backend",
    description="AI-powered phishing detection API using machine learning and URL feature extraction.",
    version="1.0.0",
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class UrlRequest(BaseModel):
    url: str


class EmailRequest(BaseModel):
    subject: str = ""
    body: str


class DomainRequest(BaseModel):
    domain: str


class BatchRequest(BaseModel):
    urls: List[str]


def load_model():
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError("Model file not found. Run python train_model.py first.")

    if not os.path.exists(FEATURE_COLUMNS_PATH):
        raise FileNotFoundError("Feature columns file not found. Run python train_model.py first.")

    model = joblib.load(MODEL_PATH)
    feature_columns = joblib.load(FEATURE_COLUMNS_PATH)

    return model, feature_columns


model, feature_columns = load_model()


def predict_single_url(url: str):
    if not url or len(url.strip()) == 0:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")

    features = extract_url_features(url)
    feature_df = pd.DataFrame([features])

    for column in feature_columns:
        if column not in feature_df.columns:
            feature_df[column] = 0

    feature_df = feature_df[feature_columns]

    prediction = int(model.predict(feature_df)[0])

    if hasattr(model, "predict_proba"):
        probability = float(model.predict_proba(feature_df)[0][1])
    else:
        probability = 1.0 if prediction == 1 else 0.0

    risk_score = calculate_risk_score(probability, features)
    risk_level = get_risk_level(risk_score)

    if risk_score >= 61:
        final_prediction = "phishing"
    elif risk_score >= 31:
        final_prediction = "suspicious"
    else:
        final_prediction = "legitimate"

    reasons = generate_reasons(url, features)

    recommendations = generate_recommendations(final_prediction, risk_score)

    return {
        "input": url,
        "inputType": "url",
        "prediction": final_prediction,
        "modelPrediction": "phishing" if prediction == 1 else "legitimate",
        "confidence": round(probability * 100, 2),
        "riskScore": risk_score,
        "riskLevel": risk_level,
        "features": features,
        "reasons": reasons,
        "recommendations": recommendations,
    }


def generate_recommendations(prediction, risk_score):
    if prediction == "phishing" or risk_score >= 86:
        return [
            "Do not open this URL.",
            "Block the URL or domain in security controls.",
            "Check if this URL was received by email or chat.",
            "Create an incident if this was found in an organization environment.",
        ]

    if prediction == "suspicious" or risk_score >= 31:
        return [
            "Review the URL carefully before opening.",
            "Check the domain reputation.",
            "Scan related emails or messages.",
            "Escalate if linked to suspicious user activity.",
        ]

    return [
        "No major phishing indicators found.",
        "Continue monitoring if this URL appears in suspicious context.",
    ]


@app.get("/")
def root():
    return {
        "message": "PhishShield AI Backend is running.",
        "docs": "/docs",
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "modelLoaded": True,
        "featureCount": len(feature_columns),
    }


@app.get("/model-info")
def model_info():
    if not os.path.exists(METRICS_PATH):
        return {
            "message": "Model metrics file not found.",
        }

    with open(METRICS_PATH, "r") as file:
        metrics = json.load(file)

    return metrics


@app.post("/predict-url")
def predict_url(request: UrlRequest):
    return predict_single_url(request.url)


@app.post("/batch-scan")
def batch_scan(request: BatchRequest):
    if not request.urls:
        raise HTTPException(status_code=400, detail="URL list cannot be empty.")

    results = []

    for url in request.urls:
        try:
            results.append(predict_single_url(url))
        except Exception as error:
            results.append({
                "input": url,
                "error": str(error),
            })

    phishing_count = len([item for item in results if item.get("prediction") == "phishing"])
    suspicious_count = len([item for item in results if item.get("prediction") == "suspicious"])
    legitimate_count = len([item for item in results if item.get("prediction") == "legitimate"])

    return {
        "total": len(results),
        "phishing": phishing_count,
        "suspicious": suspicious_count,
        "legitimate": legitimate_count,
        "results": results,
    }


@app.post("/analyze-domain")
def analyze_domain(request: DomainRequest):
    domain = request.domain.strip().lower()

    if not domain:
        raise HTTPException(status_code=400, detail="Domain cannot be empty.")

    fake_url = "http://" + domain
    result = predict_single_url(fake_url)
    result["inputType"] = "domain"

    return result


@app.post("/predict-email")
def predict_email(request: EmailRequest):
    subject = request.subject.lower()
    body = request.body.lower()
    full_text = subject + " " + body

    if not full_text.strip():
        raise HTTPException(status_code=400, detail="Email content cannot be empty.")

    suspicious_words = [
        "urgent",
        "verify",
        "password",
        "account suspended",
        "click here",
        "login",
        "security alert",
        "payment failed",
        "confirm identity",
        "limited time",
        "update your account",
        "bank",
        "wallet",
    ]

    found_keywords = [word for word in suspicious_words if word in full_text]

    urls = extract_urls_from_text(full_text)
    url_results = [predict_single_url(url) for url in urls]

    base_score = len(found_keywords) * 8

    if len(url_results) > 0:
        base_score += max(item["riskScore"] for item in url_results)

    risk_score = min(base_score, 100)
    risk_level = get_risk_level(risk_score)

    if risk_score >= 61:
        prediction = "phishing"
    elif risk_score >= 31:
        prediction = "suspicious"
    else:
        prediction = "legitimate"

    reasons = []

    if found_keywords:
        reasons.append("Email contains suspicious phishing keywords: " + ", ".join(found_keywords))

    if urls:
        reasons.append(f"Email contains {len(urls)} URL(s).")

    if any(item["prediction"] == "phishing" for item in url_results):
        reasons.append("At least one URL inside the email is predicted as phishing.")

    if not reasons:
        reasons.append("No major phishing indicators found in email content.")

    return {
        "inputType": "email",
        "prediction": prediction,
        "confidence": risk_score,
        "riskScore": risk_score,
        "riskLevel": risk_level,
        "foundKeywords": found_keywords,
        "urlsFound": urls,
        "urlResults": url_results,
        "reasons": reasons,
        "recommendations": generate_recommendations(prediction, risk_score),
    }


def extract_urls_from_text(text):
    import re

    url_pattern = r"https?://[^\s]+|www\.[^\s]+"
    urls = re.findall(url_pattern, text)

    cleaned_urls = []

    for url in urls:
        cleaned_urls.append(url.strip(".,;:!?()[]{}"))

    return cleaned_urls