"""
URL AND PHISHING DETECTOR
Cybersecurity Project

This program analyzes URLs and identifies
suspicious characteristics.
"""

from urllib.parse import urlsplit
import ipaddress
import re

# Words commonly found in suspicious URLs
SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "secure",
    "account",
    "password",
    "banking",
    "update",
    "confirm"
]

# Main function to analyze a URL
def analyze_url(url):

    url = url.strip()

    findings = []
    score = 0

    # Check whether the user entered a URL
    if not url:
        return {
            "risk": "Invalid",
            "score": 0,
            "findings": ["Please enter a URL."]
        }

    # Add a default scheme if it is missing
    if "://" not in url:
        url = "http://" + url

    # Separate the URL into parts
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
    except ValueError:
        hostname = None

    # Check whether the hostname exists
    if not hostname:
        return {
            "risk": "Invalid",
            "score": 0,
            "findings": ["Invalid URL."]
        }

    hostname = hostname.lower()
    full_url = url.lower()

    # Rule 1: Check HTTPS security
    if parsed.scheme.lower() != "https":
        score += 10
        findings.append(
            "URL does not use HTTPS (+10)"
        )

        # Rule 2: Detect IP address instead of domain
    try:
        ipaddress.ip_address(hostname)
        score += 25
        findings.append(
            "URL uses an IP address instead of a domain (+25)"
        )
    except ValueError:
        pass

    # Rule 3: Detect suspicious words
    found_words = []

    for word in SUSPICIOUS_WORDS:
        if word in full_url:
            found_words.append(word)

    if found_words:
        score += min(20, 5 * len(found_words))

        findings.append(
            "Suspicious words found: " + ", ".join(found_words)
        )

        # Rule 4: Detect @ symbol in URL
    if "@" in parsed.netloc:
        score += 20
        findings.append(
            "URL contains an @ symbol in its address (+20)"
        )

        # Rule 5: Detect punycode domains
    if "xn--" in hostname:
        score += 20
        findings.append(
            "Hostname contains suspicious punycode (+20)"
        )

        # Rule 6: Detect unusually long URLs
    if len(url) > 100:
        score += 10
        findings.append(
            "URL is unusually long (+10)"
        )

        # Rule 7: Detect too many subdomains
    if hostname.count(".") >= 3:
        score += 10
        findings.append(
            "URL contains too many subdomains (+10)"
        )

        # Rule 8: Detect shortened URLs
    SHORTENERS = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "is.gd",
        "cutt.ly"
    ]

    if any(shortener in hostname for shortener in SHORTENERS):
        score += 15
        findings.append(
            "URL uses a shortened link (+15)"
        )
        # Rule 9: Detect unusual number of hyphens
    if hostname.count("-") >= 3:
        score += 10
        findings.append(
            "Hostname contains many hyphens (+10)"
        )

    # Rule 10: Detect suspicious file extensions
    suspicious_extensions = [
        ".exe",
        ".scr",
        ".zip",
        ".apk"
    ]

    if any(full_url.endswith(ext) for ext in suspicious_extensions):
        score += 15
        findings.append(
            "URL ends with a potentially risky file extension (+15)"
        )

    # Add a message if no suspicious signs are found
    if not findings:
        findings.append(
            "No suspicious signs detected by the basic checks."
        )

    # Determine the overall risk level
    if score >= 50:
        risk = "High"
    elif score >= 25:
        risk = "Medium"
    else:
        risk = "Low"

    # Return the final analysis results
    return {
        "risk": risk,
        "score": score,
        "findings": findings
    }
    # Test the URL analyzer
if __name__ == "__main__":
    test_url = "http://youtube.com"
    result = analyze_url(test_url)

    print("\nURL ANALYSIS RESULT")
    print("-------------------")
    print("Risk:", result["risk"])
    print("Score:", result["score"])

    print("\nFindings:")
    for finding in result["findings"]:
        print("-", finding)