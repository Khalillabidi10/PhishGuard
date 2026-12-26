"""
Module de scoring de risque (0 à 100) et de décision finale en 3 classes.

Principes méthodologiques :
- Le score du moteur de règles (0-100) et la probabilité ML (0-1) restent
  toujours distincts et affichés séparément.
- La probabilité ML n'est jamais présentée directement comme un score calibré.
- La classe 'Suspecte' est une catégorie opérationnelle issue de la zone
  d'incertitude ou d'un désaccord entre les deux approches.
"""

from __future__ import annotations

from config.settings import DECISION_THRESHOLDS, RISK_LEVELS
from src.rules_engine import classify_rules_score, evaluate_rules_from_features
from src.url_features import defang_url, extract_features, validate_url


def get_risk_level(score: int) -> str:
    """
    Retourne le niveau de risque correspondant au score final (0 à 100) :
    - 0 à 29 : Faible
    - 30 à 59 : Moyen
    - 60 à 100 : Élevé
    """
    bounded = max(0, min(100, int(score)))
    for level, (low, high) in RISK_LEVELS.items():
        if low <= bounded <= high:
            return level
    return "Élevé"


def compute_final_decision(
    score_regles: int,
    proba_ml: float | None = None,
) -> dict:
    """
    Calcule la classification finale (Légitime / Suspecte / Malveillante),
    le score de risque final (0-100), le niveau de risque et la recommandation.
    """
    if proba_ml is None:
        final_score = max(0, min(100, int(round(score_regles))))
        classification = classify_rules_score(final_score)
        decision_reason = (
            "Décision basée uniquement sur le moteur de règles (modèle ML non disponible)."
        )
    else:
        final_score = max(0, min(100, int(round(0.5 * score_regles + 0.5 * (proba_ml * 100.0)))))

        high_p = DECISION_THRESHOLDS["ml_high_confidence"]
        mod_p = DECISION_THRESHOLDS["ml_moderate_confidence"]
        low_p = DECISION_THRESHOLDS["ml_low_confidence"]
        high_r = DECISION_THRESHOLDS["rules_high_score"]
        mod_r = DECISION_THRESHOLDS["rules_moderate_score"]
        low_r = DECISION_THRESHOLDS["rules_low_score"]

        if proba_ml >= high_p or score_regles >= high_r or (proba_ml >= mod_p and score_regles >= mod_r):
            classification = "Malveillante"
            decision_reason = (
                "Forte convergence d'indicateurs malveillants (confiance ML élevée et/ou score de règles élevé)."
            )
        elif proba_ml <= low_p and score_regles < low_r:
            classification = "Légitime"
            decision_reason = (
                "Aucun indicateur significatif de phishing détecté par les règles ni par le modèle ML."
            )
        else:
            classification = "Suspecte"
            decision_reason = (
                "Zone d'incertitude ou divergence entre les règles et le ML : vérification manuelle conseillée."
            )

    risk_level = get_risk_level(final_score)
    recommandation = build_security_recommendation(classification, risk_level)

    return {
        "classification_finale": classification,
        "score_risque_final": final_score,
        "niveau_risque": risk_level,
        "raison_decision": decision_reason,
        "recommandation": recommandation,
    }


def build_security_recommendation(classification: str, risk_level: str) -> str:
    """Génère une recommandation de sécurité claire et actionnable."""
    if classification == "Malveillante" or risk_level == "Élevé":
        return (
            "Ne pas ouvrir cette URL, ne saisir aucun identifiant et signaler le lien "
            "à votre équipe sécurité (SOC / CERT)."
        )
    if classification == "Suspecte" or risk_level == "Moyen":
        return (
            "Prudence requise : ne cliquez pas directement. Vérifiez l'expéditeur et "
            "accedez au service uniquement via un favori ou l'adresse officielle connue."
        )
    return (
        "Aucun indicateur critique détecté statiquement. Restez vigilant quant au "
        "contexte de réception du lien (expéditeur, urgence inhabituelle)."
    )


def analyze_url(url: str) -> dict:
    """
    Pipeline complet d'analyse statique d'une URL :
    1. Validation syntaxique.
    2. Extraction des 20 caractéristiques statiques.
    3. Évaluation du moteur de règles.
    4. Prédiction ML (si le modèle est disponible).
    5. Décision finale, score de risque (0-100) et recommandation.
    """
    is_valid, error_msg = validate_url(url)
    if not is_valid:
        raise ValueError(error_msg)

    features = extract_features(url)
    rules_res = evaluate_rules_from_features(features)

    proba_ml: float | None = None
    classification_ml = "Non disponible"
    ml_model_name = "Aucun"
    ml_error = ""

    try:
        from src.model_prediction import predict_from_features

        ml_res = predict_from_features(features)
        proba_ml = ml_res["proba_ml"]
        classification_ml = ml_res["classification_ml"]
        ml_model_name = ml_res["model_name"]
    except Exception as exc:
        ml_error = str(exc)

    decision = compute_final_decision(
        score_regles=rules_res["score_regles"],
        proba_ml=proba_ml,
    )

    return {
        "url_originale": url.strip(),
        "url_neutralisee": defang_url(url),
        "features": features,
        "score_regles": rules_res["score_regles"],
        "classification_regles": rules_res["classification_regles"],
        "regles_declenchees": rules_res["regles_declenchees"],
        "scores_par_famille": rules_res["scores_par_famille"],
        "proba_ml": proba_ml,
        "classification_ml": classification_ml,
        "ml_model_name": ml_model_name,
        "ml_error": ml_error,
        **decision,
    }
