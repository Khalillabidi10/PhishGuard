"""
Module de gestion de la base de données locale SQLite (table `analyses`).

Toutes les requêtes sont paramétrées afin de prévenir toute injection SQL.
Aucune donnée personnelle inutile n'est enregistrée, et les URLs sont
enregistrées sous forme neutralisée (`defang_url`).
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from config.settings import DB_PATH


def _get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    """Ouvre une connexion SQLite avec row_factory configurée en dictionnaire."""
    target = db_path or DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path | None = None) -> None:
    """Crée la table `analyses` si elle n'existe pas encore."""
    with _get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                date_analyse TEXT NOT NULL,
                classification_regles TEXT NOT NULL,
                classification_ml TEXT NOT NULL,
                classification_finale TEXT NOT NULL,
                score_regles INTEGER NOT NULL,
                score_risque_final INTEGER NOT NULL,
                indicateurs TEXT NOT NULL,
                recommandation TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_analysis(result: dict, db_path: Path | None = None) -> int:
    """
    Enregistre le résultat d'une analyse dans la table `analyses`
    et retourne l'identifiant créé.
    """
    init_db(db_path)

    rules = result.get("regles_declenchees", [])
    if rules:
        indicateurs_str = "; ".join(f"{r['id']}: {r['description']}" for r in rules)
    else:
        indicateurs_str = "Aucun indicateur de risque détecté"

    date_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    url_safe = result.get("url_neutralisee") or result.get("url_originale", "")

    with _get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO analyses (
                url,
                date_analyse,
                classification_regles,
                classification_ml,
                classification_finale,
                score_regles,
                score_risque_final,
                indicateurs,
                recommandation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                url_safe,
                date_iso,
                result["classification_regles"],
                result["classification_ml"],
                result["classification_finale"],
                int(result["score_regles"]),
                int(result["score_risque_final"]),
                indicateurs_str,
                result["recommandation"],
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_all_analyses(db_path: Path | None = None) -> list[dict]:
    """Retourne toutes les analyses enregistrées, de la plus récente à la plus ancienne."""
    init_db(db_path)
    with _get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM analyses ORDER BY id DESC").fetchall()
    return [dict(row) for row in rows]


def get_analysis_by_id(analysis_id: int, db_path: Path | None = None) -> dict | None:
    """Retourne une analyse par son identifiant, ou None si introuvable."""
    init_db(db_path)
    with _get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    return dict(row) if row else None


def delete_analysis(analysis_id: int, db_path: Path | None = None) -> bool:
    """Supprime une analyse par son identifiant. Retourne True si une ligne a été supprimée."""
    init_db(db_path)
    with _get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
        conn.commit()
        return cursor.rowcount > 0


def clear_analyses(db_path: Path | None = None) -> int:
    """Supprime tout l'historique et retourne le nombre de lignes supprimées."""
    init_db(db_path)
    with _get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM analyses")
        conn.commit()
        return int(cursor.rowcount)


def get_statistics(db_path: Path | None = None) -> dict[str, int]:
    """Calcule les compteurs globaux par classification finale."""
    init_db(db_path)
    with _get_connection(db_path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
        legitime = conn.execute(
            "SELECT COUNT(*) FROM analyses WHERE classification_finale = 'Légitime'"
        ).fetchone()[0]
        suspecte = conn.execute(
            "SELECT COUNT(*) FROM analyses WHERE classification_finale = 'Suspecte'"
        ).fetchone()[0]
        malveillante = conn.execute(
            "SELECT COUNT(*) FROM analyses WHERE classification_finale = 'Malveillante'"
        ).fetchone()[0]

    return {
        "total": int(total),
        "legitime": int(legitime),
        "suspecte": int(suspecte),
        "malveillante": int(malveillante),
    }
