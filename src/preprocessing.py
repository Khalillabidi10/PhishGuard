"""
Module de nettoyage, normalisation, prévention des fuites de données (data leakage)
et découpage stratifié par domaine du dataset.

Procédure documentée :
1. Suppression des valeurs manquantes et des URLs syntaxiquement invalides.
2. Normalisation prudente (espaces supprimés, schéma et domaine en minuscules,
   conservation de la casse du chemin/paramètres).
3. Suppression des doublons exacts et résolution des URLs ambiguës (labels opposés).
4. Extraction du domaine enregistré (tldextract hors-ligne) comme groupe.
5. Split stratifié par domaine en Train (70 %), Validation (15 %) et Test (15 %)
   garantissant qu'aucun domaine n'apparaît dans plus d'un ensemble.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse, urlunparse

import numpy as np
import pandas as pd

from config.settings import (
    DATA_PROCESSED_DIR,
    RANDOM_STATE,
    TEST_SIZE,
    VAL_SIZE,
)
from src.url_features import (
    _TLD_EXTRACTOR,
    extract_features,
    normalize_url_for_parsing,
    validate_url,
)


def normalize_url_preserving_features(url: str) -> str:
    """
    Normalise une URL sans détruire ses caractéristiques utiles :
    - Supprime les espaces en début/fin.
    - Passe le schéma et le nom d'hôte en minuscules.
    - Conserve la casse exacte du chemin, des paramètres et du fragment.
    """
    cleaned = url.strip()
    parsed = urlparse(normalize_url_for_parsing(cleaned))
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    return urlunparse((scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))


def extract_domain_group(url: str) -> str:
    """
    Extrait le domaine enregistré (ex: 'example.com') ou l'IP comme clé de groupe
    pour empêcher qu'un même domaine ne soit présent à la fois en train et en test.
    """
    parsed = urlparse(normalize_url_for_parsing(url))
    hostname = (parsed.hostname or "").lower()
    ext = _TLD_EXTRACTOR(hostname)
    return ext.top_domain_under_public_suffix.lower() or hostname


def clean_dataset(df: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """
    Nettoie le DataFrame brut ['url', 'label', ...] et retourne le DataFrame propre
    ainsi qu'un rapport détaillé des opérations de nettoyage.
    """
    stats = {
        "lignes_initiales": int(len(df)),
        "invalides_supprimees": 0,
        "doublons_supprimes": 0,
        "conflits_labels_supprimes": 0,
    }

    work = df.dropna(subset=["url", "label"]).copy()
    valid_mask = work["url"].astype(str).map(lambda u: validate_url(u)[0])
    stats["invalides_supprimees"] = int((~valid_mask).sum())
    work = work[valid_mask].copy()

    work["url_normalized"] = work["url"].astype(str).map(normalize_url_preserving_features)

    # Suppression des URLs ambiguës ayant à la fois label 0 et label 1
    label_nunique = work.groupby("url_normalized")["label"].nunique()
    conflicting_urls = set(label_nunique[label_nunique > 1].index)
    if conflicting_urls:
        conflict_mask = work["url_normalized"].isin(conflicting_urls)
        stats["conflits_labels_supprimes"] = int(conflict_mask.sum())
        work = work[~conflict_mask].copy()

    before_dedup = len(work)
    work = work.drop_duplicates(subset=["url_normalized"], keep="first").copy()
    stats["doublons_supprimes"] = int(before_dedup - len(work))

    work["domain_group"] = work["url_normalized"].map(extract_domain_group)
    stats["lignes_finales"] = int(len(work))
    stats["domaines_uniques"] = int(work["domain_group"].nunique())
    stats["repartition_finale"] = {
        "legitime_0": int((work["label"] == 0).sum()),
        "malveillante_1": int((work["label"] == 1).sum()),
    }

    return work.reset_index(drop=True), stats


def stratified_group_split(
    df: pd.DataFrame,
    val_size: float = VAL_SIZE,
    test_size: float = TEST_SIZE,
    random_state: int = RANDOM_STATE,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """
    Divise le dataset en Train / Validation / Test de manière stratifiée sur 'label'
    tout en gardant chaque 'domain_group' dans un seul ensemble (zéro data leakage).
    """
    rng = np.random.default_rng(random_state)

    # Pour chaque domaine, on détermine sa classe majoritaire afin de stratifier par groupe
    group_stats = (
        df.groupby("domain_group")
        .agg(label=("label", lambda s: int(s.mode().iloc[0])), count=("label", "size"))
        .reset_index()
    )

    train_groups: set[str] = set()
    val_groups: set[str] = set()
    test_groups: set[str] = set()

    for label_val in (0, 1):
        sub_groups = group_stats[group_stats["label"] == label_val]["domain_group"].to_numpy().copy()
        rng.shuffle(sub_groups)

        n_total = len(sub_groups)
        n_test = max(1, int(round(n_total * test_size)))
        n_val = max(1, int(round(n_total * val_size)))

        test_groups.update(sub_groups[:n_test])
        val_groups.update(sub_groups[n_test : n_test + n_val])
        train_groups.update(sub_groups[n_test + n_val :])

    train_df = df[df["domain_group"].isin(train_groups)].reset_index(drop=True)
    val_df = df[df["domain_group"].isin(val_groups)].reset_index(drop=True)
    test_df = df[df["domain_group"].isin(test_groups)].reset_index(drop=True)

    # Vérifications strictes anti-fuite de données
    assert set(train_df["domain_group"]).isdisjoint(set(val_df["domain_group"]))
    assert set(train_df["domain_group"]).isdisjoint(set(test_df["domain_group"]))
    assert set(val_df["domain_group"]).isdisjoint(set(test_df["domain_group"]))

    return train_df, val_df, test_df


def add_extracted_features(df: pd.DataFrame) -> pd.DataFrame:
    """Extrait les 20 caractéristiques statiques pour chaque URL du DataFrame."""
    feature_rows = [extract_features(url) for url in df["url_normalized"]]
    features_df = pd.DataFrame(feature_rows)
    return pd.concat([df.reset_index(drop=True), features_df], axis=1)


def prepare_and_save_datasets(
    raw_df: pd.DataFrame,
    provenance: dict | None = None,
    output_dir: Path | None = None,
) -> dict:
    """
    Exécute tout le pipeline de préparation : nettoyage, split anti-fuite,
    extraction des caractéristiques et sauvegarde dans `data/processed/`.
    """
    target_dir = output_dir or DATA_PROCESSED_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    cleaned_df, clean_stats = clean_dataset(raw_df)
    train_df, val_df, test_df = stratified_group_split(cleaned_df)

    train_feat = add_extracted_features(train_df)
    val_feat = add_extracted_features(val_df)
    test_feat = add_extracted_features(test_df)

    train_feat.to_csv(target_dir / "train.csv", index=False, encoding="utf-8")
    val_feat.to_csv(target_dir / "val.csv", index=False, encoding="utf-8")
    test_feat.to_csv(target_dir / "test.csv", index=False, encoding="utf-8")

    report = {
        "provenance": provenance or {},
        "nettoyage": clean_stats,
        "splits": {
            "train": {
                "total": int(len(train_feat)),
                "legitime_0": int((train_feat["label"] == 0).sum()),
                "malveillante_1": int((train_feat["label"] == 1).sum()),
                "domaines_uniques": int(train_feat["domain_group"].nunique()),
            },
            "val": {
                "total": int(len(val_feat)),
                "legitime_0": int((val_feat["label"] == 0).sum()),
                "malveillante_1": int((val_feat["label"] == 1).sum()),
                "domaines_uniques": int(val_feat["domain_group"].nunique()),
            },
            "test": {
                "total": int(len(test_feat)),
                "legitime_0": int((test_feat["label"] == 0).sum()),
                "malveillante_1": int((test_feat["label"] == 1).sum()),
                "domaines_uniques": int(test_feat["domain_group"].nunique()),
            },
        },
    }

    with open(target_dir / "dataset_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    return report
