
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

def test_official_brand_domain_is_not_flagged():
    result = analyze_url("https://www.paypal.com/signin")
    assert not any("paypal" in finding.lower() for finding in result["findings"])


def test_brand_in_deceptive_subdomain_is_flagged():
    result = analyze_url("https://paypal-login.example.com")
    assert any("paypal" in finding.lower() for finding in result["findings"])


def test_brand_in_deceptive_path_is_not_treated_as_hostname_impersonation():
    result = analyze_url("https://example.com/paypal/login")
    assert not any("paypal" in finding.lower() for finding in result["findings"])


def test_simple_brand_typo_is_flagged():
    result = analyze_url("https://paypa1.example")
    assert any("paypal" in finding.lower() for finding in result["findings"])


def test_official_subdomain_is_accepted():
    result = analyze_url("https://mail.google.com")
    assert not any("google" in finding.lower() for finding in result["findings"])


def test_punycode_hostname_is_flagged():
    result = analyze_url("https://xn--pple-43d.example")
    assert any("punycode" in finding.lower() for finding in result["findings"])


def test_brand_lookalike_helper_does_not_fuzzy_match_short_brand():
    from analyzer import _brand_impersonation
    assert _brand_impersonation("sbl-example.com") == (None, None)


def test_hostname_with_brand_and_official_domain_is_not_flagged():
    result = analyze_url("https://login.paypal.com")
    assert not any("paypal" in finding.lower() for finding in result["findings"])

