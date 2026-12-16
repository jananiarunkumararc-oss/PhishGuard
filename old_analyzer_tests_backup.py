
import pytest
from analyzer import analyze_url


def test_analyzer_returns_dictionary():
    assert isinstance(analyze_url("https://example.com"), dict)


def test_analyzer_returns_required_keys():
    result = analyze_url("https://example.com")
    assert {"risk", "score", "findings"}.issubset(result)


def test_risk_is_string():
    result = analyze_url("https://example.com")
    assert isinstance(result["risk"], str)


def test_score_is_numeric():
    result = analyze_url("https://example.com")
    assert isinstance(result["score"], (int, float))


def test_score_is_within_range():
    result = analyze_url("https://example.com")
    assert 0 <= result["score"] <= 100


def test_findings_is_a_list():
    result = analyze_url("https://example.com")
    assert isinstance(result["findings"], list)


def test_ip_address_url():
    result = analyze_url("http://127.0.0.1/login")
    assert any("IP address" in finding for finding in result["findings"])


def test_suspicious_keyword_url():
    result = analyze_url("https://example.com/verify-account")
    assert any("keyword" in finding.lower() for finding in result["findings"])


def test_http_url_detected():
    result = analyze_url("http://example.com")
    assert any("HTTPS" in finding for finding in result["findings"])


def test_empty_url():
    result = analyze_url("")
    assert isinstance(result, dict)
    assert result["risk"] == "Invalid"


def test_invalid_url():
    result = analyze_url("https://")
    assert result["risk"] == "Invalid"


def test_long_url_rejected():
    result = analyze_url("https://example.com/" + "a" * 2100)
    assert result["risk"] == "Invalid"


def test_credentials_in_url():
    result = analyze_url("https://user:password@example.com")
    assert any("user information" in finding.lower() for finding in result["findings"])
