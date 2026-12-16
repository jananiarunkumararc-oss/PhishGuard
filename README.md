# 🛡️ PhishGuard — URL Phishing Detection System

A Python-based cybersecurity project that analyzes URLs for suspicious characteristics and identifies potential phishing threats using heuristic analysis and the Google Safe Browsing API.

## 🚀 Features

- **URL Analysis:** Examines URLs for suspicious patterns and characteristics.
- **Risk Scoring:** Assigns a risk score from 0–100.
- **Brand Impersonation Detection:** Identifies suspicious brand-related domain patterns.
- **Google Safe Browsing Integration:** Checks URLs against Google's threat intelligence.
- **Interactive Dashboard:** Provides an easy-to-use interface built with Streamlit.
- **Input Validation:** Handles invalid and malformed URLs.
- **Automated Testing:** Includes 21 test cases using pytest.

## 🧰 Technologies Used

- Python
- Streamlit
- Requests
- Python-dotenv
- Google Safe Browsing API
- Pytest

## ⚙️ Installation

### 1. Clone the repository

```bash
git clone https://github.com/jananiarunkumararc-oss/PhishGuard.git
cd PhishGuard
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure the API key

Create a `.env` file in the project root:

```env
GOOGLE_SAFE_BROWSING_API_KEY=your_api_key_here
```

Never upload your `.env` file or expose your API key publicly.

### 4. Run the application

```bash
python -m streamlit run app.py
```

## 🧪 Run Tests

```bash
python -m pytest -v
```

**Current test result:** 21 tests passed.

## 🔍 How It Works

1. The user enters a URL into the dashboard.
2. PhishGuard validates the URL.
3. The heuristic analyzer examines suspicious URL characteristics.
4. A risk score and findings are generated.
5. Google Safe Browsing checks the URL for known threats.
6. Results are displayed through the Streamlit dashboard.

## ⚠️ Important Disclaimer

PhishGuard is an educational cybersecurity project. Its heuristic analysis and threat-intelligence checks cannot guarantee that a URL is safe or malicious. A low-risk result does not guarantee safety.

## 👨‍💻 Project Status

**Version:** 2.0  
**Status:** Active Development

## 📄 License

This project is currently published without a license. All rights are reserved by the repository owner unless a license is added.

---

Developed as a hands-on project to explore Python programming, web security, phishing detection, and threat intelligence.
