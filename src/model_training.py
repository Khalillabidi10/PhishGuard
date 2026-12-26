"""
Module d'entraînement et de sélection reproductible des modèles Machine Learning.

Modèles comparés sur le jeu de validation (sans jamais toucher au jeu de test) :
1. Logistic Regression (avec StandardScaler)
2. Decision Tree
3. Random Forest

Le meilleur modèle est sélectionné selon les résultats expérimentaux sur le
jeu de validation (F1-score, puis Recall, puis plus faible FPR) et sauvegardé
avec joblib dans `models/phishing_model.pkl`.
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from config.settings import DATA_PROCESSED_DIR, MODEL_PATH, MODELS_DIR, RANDOM_STATE
from src.evaluation import compute_binary_metrics
from src.url_features import FEATURE_COLUMNS


def build_candidate_models(random_state: int = RANDOM_STATE) -> dict[str, object]:
    """Construit les trois modèles candidats avec paramètres reproductibles."""
    return {
        "Logistic Regression": Pipeline([
            ("scaler", StandardScaler()),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=random_state,
                ),
            ),
        ]),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=6,
            min_samples_leaf=5,
            class_weight="balanced",
            random_state=random_state,
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=200,
            max_depth=10,
            min_samples_leaf=3,
            class_weight="balanced",
            random_state=random_state,
        ),
    }


def train_and_select_model(
    processed_dir: Path | None = None,
    model_output_path: Path | None = None,
) -> dict:
    """
    Entraîne les 3 modèles sur train.csv, les évalue sur val.csv,
    sélectionne le meilleur modèle et le sauvegarde avec joblib.
    """
    data_dir = processed_dir or DATA_PROCESSED_DIR
    out_path = model_output_path or MODEL_PATH
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    train_df = pd.read_csv(data_dir / "train.csv")
    val_df = pd.read_csv(data_dir / "val.csv")

    X_train = train_df[FEATURE_COLUMNS]
    y_train = train_df["label"].astype(int)

    X_val = val_df[FEATURE_COLUMNS]
    y_val = val_df["label"].astype(int)

    candidates = build_candidate_models()
    val_results: dict[str, dict] = {}
    trained_models: dict[str, object] = {}

    for name, model in candidates.items():
        model.fit(X_train, y_train)
        y_val_pred = model.predict(X_val)
        metrics = compute_binary_metrics(y_val, y_val_pred)
        val_results[name] = metrics
        trained_models[name] = model

    # Sélection objective basée sur les métriques de validation
    best_name = max(
        val_results.keys(),
        key=lambda n: (
            val_results[n]["f1_score"],
            val_results[n]["recall"],
            -val_results[n]["fpr"],
        ),
    )
    best_model = trained_models[best_name]

    artifact = {
        "model_name": best_name,
        "model": best_model,
        "feature_columns": FEATURE_COLUMNS,
        "validation_results": val_results,
    }
    joblib.dump(artifact, out_path)

    summary = {
        "best_model": best_name,
        "model_path": str(out_path),
        "validation_results": val_results,
    }
    with open(data_dir / "training_validation_results.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    return summary
