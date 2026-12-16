
"""
PhishGuard V1.1
URL and Phishing Detection Engine

Performs static URL analysis only.
Does not visit submitted websites.
"""

import ipaddress
import re
from urllib.parse import urlsplit


SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "secure",
    "account",
    "password",
    "banking",
    "update",
    "confirm",
]

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
}
BRAND_DOMAINS = {
    "google": ["google.com"],
    "microsoft": ["microsoft.com"],
    "paypal": ["paypal.com", "paypal.me"],
    "amazon": ["amazon.com", "amazon.in"],
    "apple": ["apple.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "netflix": ["netflix.com"],
    "whatsapp": ["whatsapp.com"],
    "sbi": ["sbi.co.in"],
}

SUSPICIOUS_EXTENSIONS = {
    ".exe",
    ".scr",
    ".zip",
    ".apk",
}

RISK_THRESHOLDS = {
    "High": 50,
    "Medium": 25,
}


def invalid_result(message):
    return {
        "risk": "Invalid",
        "score": 0,
        "findings": [message],
    }


def valid_hostname(hostname):
    """Validate a hostname without performing DNS lookups."""

    if not hostname or len(hostname) > 253:
        return False

    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass

    hostname = hostname.rstrip(".")

    if not hostname:
        return False

    labels = hostname.split(".")

    for label in labels:
        if not label or len(label) > 63:
            return False

        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
            label,
        ):
            return False

    return True


def _levenshtein_distance(left, right):
    """Return the edit distance between two short domain labels."""
    if left == right:
        return 0
    if len(left) < len(right):
        left, right = right, left

    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        current = [i]
        for j, right_char in enumerate(right, start=1):
            insert_cost = current[j - 1] + 1
            delete_cost = previous[j] + 1
            replace_cost = previous[j - 1] + (left_char != right_char)
            current.append(min(insert_cost, delete_cost, replace_cost))
        previous = current
    return previous[-1]


def _is_official_brand_domain(hostname, official_domains):
    """Accept an official domain and its true subdomains."""
    return any(
        hostname == domain or hostname.endswith("." + domain)
        for domain in official_domains
    )


def _brand_impersonation(hostname):
    """
    Detect brand names in misleading hostname labels and simple typos.

    This is a heuristic, not proof of impersonation. It deliberately avoids
    fuzzy matching for very short brand labels to reduce false positives.
    """
    labels = hostname.split(".")
    for brand, official_domains in BRAND_DOMAINS.items():
        if _is_official_brand_domain(hostname, official_domains):
            continue

        # A brand token in any hostname label is suspicious unless the
        # hostname is within that brand's official domain.
        brand_tokens = set()
        for domain in official_domains:
            brand_tokens.add(domain.split(".")[0])

        token_found = False
        typo_found = False

        for label in labels:
            # Split hyphenated labels so "paypal-secure" is recognized.
            parts = label.split("-")
            if any(part == brand for part in parts):
                token_found = True
                break

            # Detect simple one-character substitutions/insertions/deletions.
            # Only compare labels of similar length and brands >= 5 chars.
            if len(brand) >= 5:
                for part in parts:
                    if abs(len(part) - len(brand)) <= 1:
                        if _levenshtein_distance(part, brand) == 1:
                            typo_found = True
                            break
            if typo_found:
                break

        if token_found or typo_found:
            reason = "lookalike" if typo_found and not token_found else "brand name"
            return brand, reason

    return None, None


def analyze_url(url):

    if not isinstance(url, str):
        return invalid_result("URL must be text.")

    url = url.strip()

    if not url:
        return invalid_result("Please enter a URL.")

    if len(url) > 2048:
        return invalid_result("URL is too long to analyze.")

    if any(char.isspace() or ord(char) < 32 for char in url):
        return invalid_result("URL contains invalid whitespace or control characters.")

    # Add HTTPS when the user does not specify a scheme.
    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)

        # Accessing hostname and port can raise ValueError.
        hostname = parsed.hostname
        port = parsed.port

    except ValueError:
        return invalid_result("Malformed URL.")

    if parsed.scheme.lower() not in {"http", "https"}:
        return invalid_result("Unsupported URL scheme.")

    if not hostname:
        return invalid_result("URL does not contain a hostname.")

    hostname = hostname.lower().rstrip(".")
    full_url = url.lower()

    if not valid_hostname(hostname):
        return invalid_result("Invalid hostname.")

    findings = []
    score = 0

    # Rule 1: HTTPS verification
    if parsed.scheme.lower() != "https":
        score += 10
        findings.append(
            "URL does not use HTTPS (+10)"
        )

    # Rule 2: IP address detection
    try:
        ipaddress.ip_address(hostname)

        score += 25
        findings.append(
            "URL uses an IP address instead of a domain (+25)"
        )

    except ValueError:
        pass

    # Rule 3: Suspicious keywords in path and query
    search_area = (
    hostname + " " + parsed.path + "?" + parsed.query
).lower()

    found_words = [
        word for word in SUSPICIOUS_WORDS
        if re.search(
            r"(?<![a-z0-9])" + re.escape(word) + r"(?![a-z0-9])",
            search_area,
        )
    ]

    if found_words:
        points = min(20, 5 * len(found_words))
        score += points

        findings.append(
            f"Suspicious URL keywords detected: "
            f"{', '.join(found_words)} (+{points})"
        )

    # Rule 4: Username or password embedded in URL
    if parsed.username is not None or parsed.password is not None:
        score += 20
        findings.append(
            "URL contains embedded user information (+20)"
        )

    # Rule 5: Punycode detection
    if "xn--" in hostname:
        score += 20
        findings.append(
            "Hostname contains a punycode label (+20)"
        )

    # Rule 6: Unusually long URL
    if len(full_url) > 100:
        score += 10
        findings.append(
            "URL is unusually long (+10)"
        )

    # Rule 7: Excessive subdomains
    if hostname.count(".") >= 3:
        score += 10
        findings.append(
            "Hostname contains multiple subdomains (+10)"
        )

    # Rule 8: Known URL shorteners
    if any(
        hostname == domain or hostname.endswith("." + domain)
        for domain in SHORTENERS
    ):
        score += 15
        findings.append(
            "URL uses a known link shortener (+15)"
        )

    # Rule 9: Excessive hyphens
    if hostname.count("-") >= 3:
        score += 10
        findings.append(
            "Hostname contains many hyphens (+10)"
        )

    # Rule 10: Suspicious file extensions
    path = parsed.path.lower()

    if any(
        path.endswith(extension)
        for extension in SUSPICIOUS_EXTENSIONS
    ):
        score += 15
        findings.append(
            "URL ends with a potentially risky file extension (+15)"
        )

    # Rule 11: Brand impersonation and lookalike detection
    suspicious_brand, detection_reason = _brand_impersonation(hostname)
    if suspicious_brand:
        score += 25
        findings.append(
            f"Possible {suspicious_brand.title()} {detection_reason} "
            "or impersonation (+25)"
        )
    # Normalize score to 0–100
    score = min(score, 100)

    # Determine risk classification
    if score >= RISK_THRESHOLDS["High"]:
        risk = "High"

    elif score >= RISK_THRESHOLDS["Medium"]:
        risk = "Medium"

    else:
        risk = "Low"

    if not findings:
        findings.append(
            "No suspicious indicators detected by basic checks."
        )

    return {
        "risk": risk,
        "score": score,
        "findings": findings,
    }


# Standalone testing
if __name__ == "__main__":

    test_url = "https://example.com/verify-account"

    result = analyze_url(test_url)

    print("\nPHISHGUARD ANALYSIS")
    print("-------------------")
    print("URL:", test_url)
    print("Risk:", result["risk"])
    print("Score:", result["score"], "/ 100")

    print("\nFindings:")

    for finding in result["findings"]:
        print("-", finding)
