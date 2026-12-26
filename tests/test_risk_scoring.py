"""Tests unitaires pour le module de scoring et de décision (src/risk_scoring.py)."""

from src.risk_scoring import analyze_url, compute_final_decision, get_risk_level


def test_risk_levels_boundaries():
    assert get_risk_level(0) == "Faible"
    assert get_risk_level(29) == "Faible"
    assert get_risk_level(30) == "Moyen"
    assert get_risk_level(59) == "Moyen"
    assert get_risk_level(60) == "Élevé"
    assert get_risk_level(100) == "Élevé"


def test_decision_with_ml_legitimate():
    res = compute_final_decision(score_regles=5, proba_ml=0.10)
    assert res["classification_finale"] == "Légitime"
    assert res["niveau_risque"] == "Faible"
    assert 0 <= res["score_risque_final"] <= 29


def test_decision_with_ml_suspect_zone():
    """Une divergence ou une confiance intermédiaire produit la classe Suspecte."""
    res = compute_final_decision(score_regles=10, proba_ml=0.55)
    assert res["classification_finale"] == "Suspecte"
    assert res["niveau_risque"] == "Moyen"


def test_decision_with_ml_malicious():
    res = compute_final_decision(score_regles=70, proba_ml=0.90)
    assert res["classification_finale"] == "Malveillante"
    assert res["niveau_risque"] == "Élevé"
    assert res["score_risque_final"] >= 60


def test_decision_without_ml_fallback():
    res = compute_final_decision(score_regles=40, proba_ml=None)
    assert res["classification_finale"] == "Suspecte"
    assert res["score_risque_final"] == 40
    assert res["niveau_risque"] == "Moyen"


def test_analyze_url_end_to_end():
    res = analyze_url("http://192.168.1.1:8080/login/verify/@test")
    assert res["url_neutralisee"].startswith("hxxp://")
    assert res["classification_finale"] in ("Légitime", "Suspecte", "Malveillante")
    assert 0 <= res["score_risque_final"] <= 100
    assert len(res["regles_declenchees"]) >= 1
