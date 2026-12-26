"""
Module d'inférence Machine Learning pour la prédiction sur une URL ou un lot d'URLs.

La probabilité retournée par le modèle ML reste distincte du score de règles
et ne doit pas être présentée directement comme un score de risque calibré.
"""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from config.settings import MODEL_PATH
from src.url_features import FEATURE_COLUMNS, extract_features

_MODEL_CACHE: dict[str, object] | None = None


def load_trained_model(model_path: Path | None = None) -> dict:
    """Charge l'artefact joblib du modèle entraîné (avec mise en cache mémoire)."""
    global _MODEL_CACHE
    target = model_path or MODEL_PATH
    if _MODEL_CACHE is not None and model_path is None:
        return _MODEL_CACHE

    if not target.exists():
        raise FileNotFoundError(
            f"Modèle introuvable : {target}. Lancez d'abord l'entraînement."
        )

    artifact = joblib.load(target)
    if model_path is None:
        _MODEL_CACHE = artifact
    return artifact


def predict_from_features(features: dict[str, int | float], model_path: Path | None = None) -> dict:
    """
    Prédit la classe ML et la probabilité associée à partir d'un dictionnaire
    de caractéristiques déjà extraites.
    """
    artifact = load_trained_model(model_path)
    model = artifact["model"]
    feature_cols = artifact.get("feature_columns", FEATURE_COLUMNS)

    row_df = pd.DataFrame([[features[c] for c in feature_cols]], columns=feature_cols)
    proba_malicious = float(model.predict_proba(row_df)[0][1])
    pred_label = int(model.predict(row_df)[0])

    return {
        "model_name": artifact["model_name"],
        "proba_ml": round(proba_malicious, 4),
        "pred_label_ml": pred_label,
        "classification_ml": "Malveillante" if pred_label == 1 else "Légitime",
    }


def predict_url(url: str, model_path: Path | None = None) -> dict:
    """Extrait les caractéristiques d'une URL et exécute la prédiction ML."""
    features = extract_features(url)
    result = predict_from_features(features, model_path=model_path)
    result["features"] = features
    return result


def predict_batch(features_df: pd.DataFrame, model_path: Path | None = None) -> tuple[np.ndarray, np.ndarray]:
    """Prédit les classes (0/1) et probabilités sur un DataFrame de caractéristiques."""
    artifact = load_trained_model(model_path)
    model = artifact["model"]
    feature_cols = artifact.get("feature_columns", FEATURE_COLUMNS)

    X = features_df[feature_cols]
    preds = model.predict(X)
    probas = model.predict_proba(X)[:, 1]
    return preds, probas
