"""
Module de calcul des métriques d'évaluation scientifique.

Permet d'évaluer de manière identique et équitable :
- Les modèles de Machine Learning (Logistic Regression, Decision Tree, Random Forest)
- Le moteur de règles expertes (en classification binaire Malveillante vs Non-Malveillante)

Métriques calculées :
- Accuracy, Precision, Recall, F1-score
- Matrice de confusion (TN, FP, FN, TP)
- Taux de faux positifs : FPR = FP / (FP + TN)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd

from config.settings import DATA_PROCESSED_DIR, EVALUATION_RESULTS_PATH, MODEL_PATH
from src.rules_engine import evaluate_rules_from_features
from src.url_features import FEATURE_COLUMNS


def compute_binary_metrics(
    y_true: Iterable[int],
    y_pred: Iterable[int],
) -> dict:
    """
    Calcule les métriques de classification binaire (0 = Légitime, 1 = Malveillante).

    - Faux positif (FP) : URL légitime (0) déclarée malveillante (1).
    - Faux négatif (FN) : URL malveillante (1) déclarée légitime (0).
    """
    yt = np.asarray(list(y_true), dtype=int)
    yp = np.asarray(list(y_pred), dtype=int)

    if yt.shape != yp.shape:
        raise ValueError("y_true et y_pred doivent avoir la même taille.")

    tp = int(np.sum((yt == 1) & (yp == 1)))
    tn = int(np.sum((yt == 0) & (yp == 0)))
    fp = int(np.sum((yt == 0) & (yp == 1)))
    fn = int(np.sum((yt == 1) & (yp == 0)))

    total = len(yt)
    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "fpr": round(fpr, 4),
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "total": int(total),
    }


def evaluate_rules_on_test(test_df: pd.DataFrame) -> dict:
    """
    Évalue le moteur de règles sur le jeu de test indépendant.

    En évaluation binaire stricte (comparaison avec la vérité terrain 0/1) :
    - 'Malveillante' -> 1
    - 'Légitime' ou 'Suspecte' -> 0

    La répartition opérationnelle en 3 classes est également fournie à titre
    informatif, en précisant que 'Suspecte' n'est pas une vérité terrain mesurée.
    """
    y_true = test_df["label"].astype(int).tolist()
    y_pred_binary: list[int] = []
    three_class_counts = {"Légitime": 0, "Suspecte": 0, "Malveillante": 0}

    for _, row in test_df.iterrows():
        features = {col: row[col] for col in FEATURE_COLUMNS}
        res = evaluate_rules_from_features(features)
        cls = res["classification_regles"]
        three_class_counts[cls] = three_class_counts.get(cls, 0) + 1
        y_pred_binary.append(1 if cls == "Malveillante" else 0)

    metrics = compute_binary_metrics(y_true, y_pred_binary)
    return {
        "metrics": metrics,
        "repartition_3_classes": three_class_counts,
        "note_classe_suspecte": (
            "La classe 'Suspecte' est une catégorie opérationnelle de vigilance "
            "et non une vérité terrain mesurée dans le dataset."
        ),
    }


def compare_rules_and_ml_on_test(
    processed_dir: Path | None = None,
    model_path: Path | None = None,
    output_path: Path | None = None,
) -> dict:
    """
    Compare scientifiquement le moteur de règles et le meilleur modèle ML
    sur le même jeu de test indépendant (`data/processed/test.csv`).
    Sauvegarde le rapport dans `data/processed/evaluation_results.json`.
    """
    data_dir = processed_dir or DATA_PROCESSED_DIR
    m_path = model_path or MODEL_PATH
    out_path = output_path or EVALUATION_RESULTS_PATH

    test_df = pd.read_csv(data_dir / "test.csv")
    y_true = test_df["label"].astype(int).tolist()

    rules_eval = evaluate_rules_on_test(test_df)

    ml_eval: dict | None = None
    ml_status = "disponible"
    ml_error = ""

    if not m_path.exists():
        ml_status = "non_disponible"
        ml_error = f"Modèle ML absent ({m_path}). Entraînement requis."
    else:
        try:
            from src.model_prediction import load_trained_model, predict_batch

            artifact = load_trained_model(m_path)
            y_pred_ml, _ = predict_batch(test_df, model_path=m_path)
            ml_eval = {
                "model_name": artifact["model_name"],
                "metrics": compute_binary_metrics(y_true, y_pred_ml),
            }
        except Exception as exc:
            ml_status = "non_disponible"
            ml_error = str(exc)

    report = {
        "test_set": {
            "total": int(len(test_df)),
            "legitime_0": int((test_df["label"] == 0).sum()),
            "malveillante_1": int((test_df["label"] == 1).sum()),
        },
        "regles": rules_eval,
        "ml_status": ml_status,
        "ml_error": ml_error,
        "ml": ml_eval,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    return report
