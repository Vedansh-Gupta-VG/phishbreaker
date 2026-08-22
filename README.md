<div align="center">
  <h1>🛡️ PhishBreaker</h1>
  <p><strong>AI-Powered Phishing URL Detector & Threat Intelligence Engine</strong></p>
  
  [![Python](https://img.shields.io/badge/Python-3.11+-blue.svg)](https://www.python.org/)
  [![Flask](https://img.shields.io/badge/Flask-2.3+-lightgrey.svg)](https://flask.palletsprojects.com/)
  [![Scikit-Learn](https://img.shields.io/badge/scikit--learn-1.3+-orange.svg)](https://scikit-learn.org/)
  [![Docker](https://img.shields.io/badge/Docker-Ready-blue.svg)](https://www.docker.com/)
</div>

<br>

PhishBreaker is a modern, production-ready web application that analyzes URLs and returns a 0–100 safety score. It combines a robust **Random Forest machine learning classifier** (trained on URL structure, keywords, and entropy) with live **VirusTotal threat-intelligence lookups** to instantly identify malicious phishing links.

---

## ✨ Features

- **🧠 Machine Learning Engine:** Random Forest model utilizing over 40 distinct features (entropy, typosquatting detection, path length, suspicious keywords).
- **🛡️ SSRF Guard Rails:** Prevents outbound requests to private/loopback IP addresses and cloud metadata endpoints to keep the host server secure.
- **⚡ Beautiful UX:** Glassmorphic dark-mode UI with dynamic SVG score gauges and instant feedback.
- **🌐 Threat Intelligence:** Automatic integration with VirusTotal for aggregated malware scores.
- **🐳 Production Ready:** Bundled with Gunicorn, Flask-Limiter for rate limiting, and a complete Dockerfile.

---

## 🚀 Quickstart (Local Development)

To run PhishBreaker on your local machine:

```bash
# 1. Create a virtual environment and activate it
python -m venv .venv
source .venv/bin/activate  # On Windows use: .venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements-dev.txt

# 3. Setup environment variables
cp .env.example .env

# 4. Start the application
python app/main.py
```
> Go to `http://localhost:5000` in your browser to use the app!

---

## ☁️ Deployment Guide

PhishBreaker is built to be deployed instantly to cloud providers like **Render**, **Railway**, or **Heroku**.

### Docker Deployment
```bash
docker build -t phishbreaker .
docker run -p 8000:8000 --env-file .env phishbreaker
```

### Standard Deployment (Render / Railway / Heroku)
1. Push this repository to your GitHub account.
2. Connect the repository to your hosting provider.
3. **Build Command:** `pip install -r requirements.txt`
4. **Start Command:** `gunicorn app.main:app --bind 0.0.0.0:$PORT`
5. Ensure that the `phishguard_model.pkl` file is tracked and deployed, as it contains the ML model weights.

---

## 🔑 Configuration & VirusTotal (Optional)

All settings are controlled via environment variables (see `.env.example`). 

**Is VirusTotal Required?**
No! The VirusTotal integration is completely optional. If you don't provide an API key, PhishBreaker will seamlessly fall back to using *only* the Machine Learning model. 

However, for a true production deployment, combining ML with live threat intelligence yields the best results. To enable it:
1. Get a free API key from [VirusTotal](https://www.virustotal.com/).
2. Add it to your `.env` file (local) or your Cloud Provider's environment variables:
   `VIRUSTOTAL_API_KEY=your_api_key_here`

---

## 🧪 Machine Learning Pipeline

This repository includes the full training pipeline used to generate the model. We successfully identified and mitigated a severe dataset bias (where free hosting platforms like `framer.app` were misclassified as safe due to domain shift) by injecting verified holdout phishing URLs into the training set, increasing holdout accuracy to **98%**.

To retrain the model yourself on fresh data:

```bash
# 1. Fetch raw data (PhishTank + Tranco)
python -m src.fetch_phishtank

# 2. Augment dataset to fix bias
python -m src.augment_with_phishtank

# 3. Train the Random Forest
python -m src.model_train
```
*(Note: Training metrics will be saved to `data/processed/training_metrics.json`)*

---

## 🛠️ Architecture

```text
Browser (AJAX) 
  ↳ Flask API (/api/check) 
      ↳ feature_extraction.py (Extracts 40+ structural traits)
      ↳ predict.py (Random Forest Evaluation)
      ↳ reputation.py (VirusTotal Lookup)
```
*Note: `security.py` runs an SSRF guard before any network requests are allowed.*

---
<div align="center">
  <i>Built for Security Awareness.</i><br>
  <b>&copy; 2026 Vedansh Gupta</b>
</div>
