"""Tests unitaires pour le moteur de règles (src/rules_engine.py)."""

from config.settings import RULE_FAMILY_CAPS
from src.rules_engine import evaluate_rules


def test_legitimate_url_low_score():
    result = evaluate_rules("https://www.python.org/downloads/")
    assert result["score_regles"] < 25
    assert result["classification_regles"] == "Légitime"
    assert result["regles_declenchees"] == []


def test_single_suspicious_keyword_not_malicious():
    """Un seul mot-clé comme 'login' ne doit jamais classer une URL comme Malveillante."""
    result = evaluate_rules("https://www.example.com/login")
    assert result["classification_regles"] != "Malveillante"
    assert result["score_regles"] == 10


def test_high_risk_phishing_url():
    result = evaluate_rules(
        "http://192.168.10.5:8080/secure/login/verify/paypal.com/@redirect%20%2F"
    )
    assert result["score_regles"] >= 65
    assert result["classification_regles"] == "Malveillante"
    rule_ids = {r["id"] for r in result["regles_declenchees"]}
    assert "R01" in rule_ids
    assert "R05" in rule_ids
    assert "R06" in rule_ids


def test_family_caps_and_max_score_100():
    """Vérifie que les plafonds par famille et la borne 100 sont respectés."""
    extreme_url = (
        "http://192.168.1.1:8888/login/verify/secure/account/update/confirm/"
        "a-b-c-d-e-f-1234567890/@test%20%21%22?" + "x=" + "a" * 120
    )
    result = evaluate_rules(extreme_url)
    assert 0 <= result["score_regles"] <= 100
    for fam, cap in RULE_FAMILY_CAPS.items():
        assert result["scores_par_famille"][fam] <= cap


def test_rule_metadata_completeness():
    result = evaluate_rules("http://bit.ly/3xYz")
    assert len(result["regles_declenchees"]) >= 1
    for rule in result["regles_declenchees"]:
        assert {"id", "famille", "description", "gravite", "points", "explication"} <= set(
            rule.keys()
        )
