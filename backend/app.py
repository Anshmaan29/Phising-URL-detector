"""Flask backend for Phishing URL Detection.

This app exposes two endpoints:

* GET /              -> health check text message
* GET/POST /predict  -> accepts a URL and returns prediction, label, and confidence

The model file `rf_model.pkl` must be placed under `backend/model/`.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict

from flask import Flask, jsonify, request
import joblib
import numpy as np
import pandas as pd
import tldextract

from utils.feature_extractor import extract_features


app = Flask(__name__)


@app.after_request
def add_cors_headers(response):
	"""Add basic CORS headers so the frontend on :8000 can call the API."""

	response.headers["Access-Control-Allow-Origin"] = "http://127.0.0.1:8000"
	response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
	response.headers["Access-Control-Allow-Headers"] = "Content-Type"
	return response


TRUSTED_DOMAINS = {
	"google.com",
	"facebook.com",
	"youtube.com",
	"amazon.com",
	"twitter.com",
	"github.com",
	"linkedin.com",
	"microsoft.com",
	"apple.com",
	"stackoverflow.com",
	"instagram.com",
	"wikipedia.org",
}

PHISHING_THRESHOLD = 0.70  # tune this (0.5 = permissive, 0.7 = conservative)


MODEL_PATH = os.path.join(os.path.dirname(__file__), "model", "rf_model.pkl")


def load_model(model_path: str = MODEL_PATH):
	"""Load the trained model from disk.

	If the file does not exist or loading fails, this function raises an exception.
	"""

	if not os.path.isfile(model_path):
		raise FileNotFoundError(
			f"Model file not found at {model_path}. Please place rf_model.pkl there."
		)

	model = joblib.load(model_path)
	return model


try:
	model = load_model()
except Exception as exc:  # pragma: no cover - defensive; visible via API
	# Instead of crashing the app at import time, keep a clear message and
	# handle gracefully in the /predict endpoint.
	model = None
	model_load_error = str(exc)
else:
	model_load_error = ""


def _prepare_features(url: str) -> Dict[str, Any]:
	"""Extract features from URL and convert to the model's input format.

	Returns a dictionary so we can both feed the model and, if needed, debug.
	"""

	features_dict = extract_features(url)

	# Preserve deterministic feature order for the model
	feature_order = [
		"url_length",
		"hostname_length",
		"path_length",
		"count_dots",
		"count_hyphens",
		"count_at",
		"count_question",
		"count_equal",
		"count_digits",
		"has_ip",
		"has_https",
		"count_subdirs",
		"tld_length",
	]

	x = np.array([[features_dict.get(name, 0) for name in feature_order]], dtype=float)
	features_dict["_vector"] = x
	return features_dict


@app.route("/", methods=["GET"])
def index():
	"""Simple health check endpoint."""

	return "Phishing Detection API is running"


def _get_url_from_request() -> str | None:
	"""Extract URL from query parameter or JSON body.

	Accepts:
	  - /predict?url=...
	  - JSON body: {"url": "http://example.com"}
	"""

	url = request.args.get("url")
	if url:
		return url

	if request.is_json:
		try:
			data = request.get_json(silent=True) or {}
			url = data.get("url")
			if isinstance(url, str):
				return url
		except Exception:
			# Ignore bad JSON
			pass

	# As a final fallback, attempt to read raw body as JSON
	try:
		raw_data = request.data.decode("utf-8") if request.data else ""
		if raw_data:
			data = json.loads(raw_data)
			url = data.get("url")
			if isinstance(url, str):
				return url
	except Exception:
		pass

	return None


@app.route("/predict", methods=["OPTIONS"])
def predict_options():
	"""Handle CORS preflight for /predict."""

	return ("", 204)


@app.route("/predict", methods=["GET", "POST"])
def predict_url():
	"""Predict whether a URL is phishing or safe using whitelist + thresholding."""

	if model is None:
		return (
			jsonify(
				{
					"error": "Model not available",
					"details": model_load_error,
				}
			),
			500,
		)

	# get url from GET or JSON POST
	if request.method == "GET":
		url = request.args.get("url", "")
	else:
		payload = request.get_json(silent=True) or {}
		url = payload.get("url", "")

	if not url:
		return (
			jsonify(
				{"error": "Please provide a URL via ?url= or JSON {\"url\": ...}"}
			),
			400,
		)

	# Normalize input: add scheme if missing
	url = url.strip()
	if not url.startswith("http://") and not url.startswith("https://"):
		url = "https://" + url  # default to https for feature consistency

	# Quick whitelist check (exact registered domain match)
	ext = tldextract.extract(url)
	domain = ext.domain or ""
	suffix = ext.suffix or ""
	registered = f"{domain}.{suffix}" if domain and suffix else domain

	if registered in TRUSTED_DOMAINS:
		return jsonify(
			{
				"url": url,
				"prediction": 0,
				"result": "SAFE (whitelisted)",
				"confidence": 1.0,
			}
		)

	# Extract features (assumes extract_features defined/imported)
	feats = extract_features(url)
	x = pd.DataFrame([feats])

	# Default fallback
	pred_int = 0
	confidence = 0.5

	# Use predict_proba if available (safer)
	try:
		if hasattr(model, "predict_proba"):
			proba = model.predict_proba(x)[0]
			# binary classifier expected: proba[1] is phishing probability
			if len(proba) == 2:
				phishing_prob = float(proba[1])
			else:
				# multi-class fallback: take highest prob as "confidence"
				phishing_prob = float(max(proba))
			# threshold to determine phishing
			pred_int = 1 if phishing_prob >= PHISHING_THRESHOLD else 0
			confidence = phishing_prob if pred_int == 1 else 1.0 - phishing_prob
		else:
			# no predict_proba: fall back to predict()
			y = model.predict(x)[0]
			pred_int = int(y)
			confidence = 0.6  # conservative neutral score
	except Exception as e:
		# If prediction fails, return safe fallback and log if needed
		print("Prediction error:", e)
		return (
			jsonify(
				{
					"url": url,
					"prediction": 0,
					"result": "SAFE (prediction error/fallback)",
					"confidence": 0.0,
					"error": str(e),
				}
			),
			500,
		)

	result_label = "PHISHING" if pred_int == 1 else "SAFE"

	return jsonify(
		{
			"url": url,
			"prediction": pred_int,
			"result": result_label,
			"confidence": round(confidence, 4),
		}
	)


if __name__ == "__main__":
	# Run the Flask development server with specified host and port
	app.run(host="0.0.0.0", port=5001, debug=True)
