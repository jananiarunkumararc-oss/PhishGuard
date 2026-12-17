
import os
import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")

if not API_KEY:
    try:
        import streamlit as st
        API_KEY = st.secrets.get("GOOGLE_SAFE_BROWSING_API_KEY")
    except Exception:
        API_KEY = None
API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

def check_url(url):
    """Check a URL against Google's Safe Browsing database."""

    if not API_KEY:
        return {
            "status": "error",
            "message": "Google API key not configured."
        }

    payload = {
        "client": {
            "clientId": "phishguard",
            "clientVersion": "2.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [
                {"url": url}
            ]
        }
    }

    try:
        response = requests.post(
            API_URL,
            params={"key": API_KEY},
            json=payload,
            timeout=15
        )

        response.raise_for_status()
        data = response.json()

        matches = data.get("matches", [])

        if matches:
            return {
                "status": "malicious",
                "message": "Google detected a potential threat.",
                "matches": matches
            }

        return {
            "status": "safe",
            "message": "No threats found in Google Safe Browsing."
        }

    except requests.exceptions.Timeout:
        return {
            "status": "error",
            "message": "Google API request timed out."
        }

    except requests.exceptions.RequestException as error:
        return {
            "status": "error",
            "message": f"Google API request failed: {error}"
        }
