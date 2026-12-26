"""
Module de chargement et de collecte hors-ligne des datasets d'URLs.

Ce module sert uniquement à constituer et charger les jeux de données dans
`data/raw/`. L'analyse d'URL en production reste 100 % hors-ligne.

Sources supportées :
- Fichiers CSV locaux (ex: exports PhishTank, Kaggle, URLhaus) placés dans `data/raw/`.
- Flux publics (OpenPhish feed, Tranco top domains) téléchargeables à la demande.
"""

from __future__ import annotations

import csv
import io
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

import pandas as pd

from config.settings import DATA_RAW_DIR

USER_AGENT = "PhishGuard-Academic-Research/1.0"

# Mappage standard des labels textuels vers vérité terrain binaire (0=Légitime, 1=Malveillante)
LABEL_MAPPING: dict[str, int] = {
    "0": 0,
    "legitimate": 0,
    "legit": 0,
    "benign": 0,
    "good": 0,
    "safe": 0,
    "1": 1,
    "phishing": 1,
    "malicious": 1,
    "bad": 1,
    "malware": 1,
}


def _normalize_label(value: object) -> int | None:
    """Convertit un label brut en 0 (Légitime) ou 1 (Malveillante), ou None si inconnu."""
    if pd.isna(value):
        return None
    key = str(value).strip().lower()
    return LABEL_MAPPING.get(key)


def load_local_csv(
    filepath: Path,
    url_col: str = "url",
    label_col: str = "label",
    source_name: str | None = None,
) -> pd.DataFrame:
    """
    Charge un fichier CSV local et standardise ses colonnes vers :
    ['url', 'label', 'original_label', 'source'].
    """
    df = pd.read_csv(filepath, low_memory=False)
    if url_col not in df.columns or label_col not in df.columns:
        raise ValueError(
            f"Colonnes attendues '{url_col}' et '{label_col}' absentes de {filepath.name}. "
            f"Colonnes disponibles : {list(df.columns)}"
        )

    out = pd.DataFrame()
    out["url"] = df[url_col].astype(str)
    out["original_label"] = df[label_col].astype(str)
    out["label"] = df[label_col].map(_normalize_label)
    out["source"] = source_name or filepath.stem

    out = out.dropna(subset=["label"]).copy()
    out["label"] = out["label"].astype(int)
    return out


def fetch_openphish_feed(limit: int = 1000, timeout: int = 15) -> pd.DataFrame:
    """
    Télécharge le flux public OpenPhish (URLs de phishing actives confirmées).
    Conserve le label original 'phishing' (1).
    """
    req = Request("https://openphish.com/feed.txt", headers={"User-Agent": USER_AGENT})
    with urlopen(req, timeout=timeout) as resp:
        lines = resp.read().decode("utf-8", errors="ignore").splitlines()

    urls = [line.strip() for line in lines if line.strip()][:limit]
    return pd.DataFrame({
        "url": urls,
        "original_label": "openphish_phishing",
        "label": 1,
        "source": "openphish",
    })


def fetch_tranco_legitimate(limit: int = 1000, timeout: int = 20) -> pd.DataFrame:
    """
    Télécharge la liste publique Tranco (domaines légitimes les plus populaires)
    et construit des URLs HTTPS représentatives pour la classe légitime (0).
    """
    req = Request("https://tranco-list.eu/top-1m.csv.zip", headers={"User-Agent": USER_AGENT})
    with urlopen(req, timeout=timeout) as resp:
        raw_bytes = resp.read()

    urls: list[str] = []
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        csv_name = zf.namelist()[0]
        with zf.open(csv_name) as f:
            reader = csv.reader(io.TextIOWrapper(f, encoding="utf-8", errors="ignore"))
            for i, row in enumerate(reader):
                if i >= limit:
                    break
                if len(row) >= 2:
                    domain = row[1].strip()
                    if domain:
                        urls.append(f"https://www.{domain}/")

    return pd.DataFrame({
        "url": urls,
        "original_label": "tranco_top_domain",
        "label": 0,
        "source": "tranco",
    })


def build_raw_dataset(
    output_path: Path | None = None,
    phishing_limit: int = 1000,
    legit_limit: int = 1000,
) -> tuple[pd.DataFrame, dict]:
    """
    Construit le dataset brut combiné dans `data/raw/dataset_raw.csv` en
    fusionnant les fichiers locaux éventuels ou en collectant les flux publics.
    Retourne le DataFrame et un dictionnaire de traçabilité des sources.
    """
    DATA_RAW_DIR.mkdir(parents=True, exist_ok=True)
    target_path = output_path or (DATA_RAW_DIR / "dataset_raw.csv")

    frames: list[pd.DataFrame] = []

    # 1. Chargement des CSV locaux personnalisés s'ils existent
    for csv_file in sorted(DATA_RAW_DIR.glob("*.csv")):
        if csv_file.name == target_path.name:
            continue
        try:
            df_local = load_local_csv(csv_file)
            frames.append(df_local)
        except ValueError:
            # Ignore les CSV n'ayant pas les colonnes attendues
            continue

    # 2. Si aucun fichier local suffisant, collecte depuis OpenPhish + Tranco
    if not frames:
        df_phish = fetch_openphish_feed(limit=phishing_limit)
        df_legit = fetch_tranco_legitimate(limit=legit_limit)
        frames.extend([df_phish, df_legit])

    combined = pd.concat(frames, ignore_index=True)
    combined.to_csv(target_path, index=False, encoding="utf-8")

    provenance = {
        "date_collecte_utc": datetime.now(timezone.utc).isoformat(),
        "fichier_sortie": str(target_path),
        "total_brut": int(len(combined)),
        "repartition_labels": {
            "legitime_0": int((combined["label"] == 0).sum()),
            "malveillante_1": int((combined["label"] == 1).sum()),
        },
        "sources": combined["source"].value_counts().to_dict(),
    }
    return combined, provenance
