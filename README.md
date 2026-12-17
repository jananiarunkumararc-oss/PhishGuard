# 🛡️ PhishGuard — URL Phishing Detection System

**A Python-based cybersecurity application that analyzes URLs, detects suspicious patterns, and checks potential threats using Google Safe Browsing.**

<p align="center">
  <a href="https://linksential.streamlit.app">🚀 Live Demo</a> ·
  <a href="https://github.com/jananiarunkumarc-oss/PhishGuard">💻 GitHub Repository</a>
</p>

---

## 📌 Overview

PhishGuard is an educational cybersecurity project designed to identify potentially suspicious URLs through heuristic analysis and Google Safe Browsing threat intelligence.

It provides a simple Streamlit dashboard where users can submit URLs and review risk scores, detection findings, and threat-check results.

## ✨ Features

- **URL Analysis:** Examines URLs for suspicious patterns and characteristics.
- **Risk Scoring:** Generates a risk score from 0–100.
- **Brand Impersonation Detection:** Identifies suspicious brand-related domain patterns.
- **Google Safe Browsing Integration:** Checks URLs against Google's threat intelligence.
- **Interactive Dashboard:** User-friendly interface built with Streamlit.
- **Input Validation:** Handles invalid and malformed URLs.
- **Scan History:** Displays previous scans during the application session.
- **Automated Testing:** Includes 21 pytest test cases.

## 🖥️ Application Screenshots

### Low Risk — Google
![Low Risk Scan](screenshots/google-low.png.png)

### High Risk — Localhost Test
![High Risk Scan](screenshots/localhost-high.png.png)

### Medium Risk — Brand Lookalike Test
![Medium Risk Scan](screenshots/paypal-lookalike-medium.png.png)

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Streamlit | Interactive web dashboard |
| Requests | API communication |
| Python-dotenv | Environment variable management |
| Google Safe Browsing API | Threat intelligence checks |
| Pytest | Automated testing |

## ⚙️ How It Works

1. The user enters a URL into the dashboard.
2. PhishGuard validates the submitted URL.
3. The heuristic analyzer examines suspicious URL characteristics.
4. A risk score and detection findings are generated.
5. Google Safe Browsing checks the URL for known threats.
6. The dashboard displays the analysis results.

## 🚀 Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/jananiarunkumarc-oss/PhishGuard.git
cd PhishGuard
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure Google Safe Browsing API

Create a `.env` file in the project root:

```env
GOOGLE_SAFE_BROWSING_API_KEY=your_api_key_here
```

Replace the placeholder with your own Google Safe Browsing API key.

**Important:** Never upload your `.env` file or expose your API key publicly.

### 4. Run the application

```bash
python -m streamlit run app.py
```

The dashboard will open in your browser.

## 🧪 Running Tests

Run the automated test suite:

```bash
python -m pytest -q
```

**Latest recorded test result:** 21 tests passed.

## 🔐 Security and Limitations

PhishGuard is an educational project and is not a replacement for professional security tools.

- Heuristic analysis may produce false positives or false negatives.
- Google Safe Browsing checks depend on the availability and response of the external API.
- A low-risk score does not guarantee that a URL is safe.
- Users should avoid entering sensitive information on unfamiliar websites.

## 📊 Project Information

| Detail | Information |
|---|---|
| Project | PhishGuard |
| Version | 2.0 |
| Category | Cybersecurity / Web Security |
| Interface | Streamlit |
| Status | Active Development |
| Testing | 21 passing tests (latest recorded run) |

## 👨‍💻 Learning Outcomes

This project explores practical concepts in:

- Python application development
- URL validation and heuristic analysis
- Cybersecurity and phishing detection
- REST API integration
- Environment variable and API key management
- Automated testing with pytest
- Git, GitHub, and application deployment

---

**Built as a hands-on project to explore Python programming, web security, phishing detection, and threat intelligence.**