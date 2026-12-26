"""Tests unitaires pour le module d'extraction de caractéristiques (src/url_features.py)."""

import pytest

from src.url_features import (
    FEATURE_COLUMNS,
    defang_url,
    extract_features,
    extract_features_vector,
    validate_url,
)


def test_validate_url_valid():
    ok, msg = validate_url("https://www.google.com/search?q=phishing")
    assert ok is True
    assert msg == ""


def test_validate_url_rejects_empty_and_dangerous_schemes():
    assert validate_url("")[0] is False
    assert validate_url("   ")[0] is False
    assert validate_url("javascript:alert(1)")[0] is False
    assert validate_url("data:text/html,<script>alert(1)</script>")[0] is False
    assert validate_url("https://example.com/with space")[0] is False


def test_validate_url_rejects_too_long():
    long_url = "https://example.com/" + "a" * 2100
    ok, _ = validate_url(long_url)
    assert ok is False


def test_defang_url():
    assert defang_url("https://login.example.com") == "hxxps://login[.]example[.]com"
    assert defang_url("http://192.168.1.1/test") == "hxxp://192[.]168[.]1[.]1/test"


def test_extract_features_legitimate_url():
    features = extract_features("https://www.wikipedia.org/wiki/Python")
    assert set(features.keys()) == set(FEATURE_COLUMNS)
    assert features["has_https"] == 1
    assert features["has_ip_address"] == 0
    assert features["has_at_symbol"] == 0
    assert features["has_shortener"] == 0
    assert features["has_typosquatting"] == 0
    assert features["subdomain_count"] == 1


def test_extract_features_ip_and_unusual_port():
    features = extract_features("http://192.168.1.45:8080/login/verify.php?user=1&token=abc")
    assert features["has_ip_address"] == 1
    assert features["has_https"] == 0
    assert features["has_unusual_port"] == 1
    assert features["has_suspicious_words"] == 1
    assert features["suspicious_word_count"] >= 2
    assert features["query_param_count"] == 2


def test_extract_features_obfuscation_and_subdomains():
    features = extract_features(
        "http://secure.login.account.paypal.com.evil-domain.xyz/@redirect%20test"
    )
    assert features["has_at_symbol"] == 1
    assert features["has_encoded_chars"] == 1
    assert features["encoded_char_count"] == 1
    assert features["has_excessive_subdomains"] == 1
    assert features["has_typosquatting"] == 1


def test_extract_features_shortener():
    features = extract_features("https://bit.ly/3xYzAbC")
    assert features["has_shortener"] == 1


def test_extract_features_typosquatting_leetspeak():
    features = extract_features("https://www.paypa1-security.com/signin")
    assert features["has_typosquatting"] == 1
    # L'URL officielle ne doit pas être marquée comme typosquatting
    legit = extract_features("https://www.paypal.com/signin")
    assert legit["has_typosquatting"] == 0


def test_extract_features_vector_order():
    vec = extract_features_vector("https://example.com")
    assert len(vec) == len(FEATURE_COLUMNS)
