"""
Point d'entrée principal de l'application Streamlit PhishGuard.

Page d'accueil : présentation du projet, fonctionnement en 5 étapes et
statistiques globales issues de l'historique local.
"""

from __future__ import annotations

import streamlit as st

st.set_page_config(
    page_title="PhishGuard — Détection statique de phishing",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _load_global_stats() -> dict:
    """Charge les statistiques globales depuis SQLite si disponible."""
    try:
        from src.database import get_statistics, init_db

        init_db()
        return get_statistics()
    except Exception:
        return {"total": 0, "legitime": 0, "suspecte": 0, "malveillante": 0}


def main() -> None:
    st.title("🛡️ PhishGuard")
    st.subheader("Application intelligente d'analyse statique et de détection d'URLs malveillantes")

    st.info(
        "🔒 **Analyse 100 % hors-ligne** : PhishGuard n'ouvre jamais les URLs saisies, "
        "n'exécute aucun script et n'effectue aucune requête HTTP ou DNS."
    )

    stats = _load_global_stats()
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Analyses enregistrées", stats.get("total", 0))
    col2.metric("Légitimes", stats.get("legitime", 0))
    col3.metric("Suspectes", stats.get("suspecte", 0))
    col4.metric("Malveillantes", stats.get("malveillante", 0))

    st.divider()

    st.markdown("### Comment fonctionne PhishGuard ?")
    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown("#### 1. Validation & Extraction")
        st.write(
            "Vérification syntaxique stricte puis extraction de 20 caractéristiques "
            "structurelles et de sécurité (longueur, sous-domaines, IP, `@`, "
            "typosquatting, encodage)."
        )
    with c2:
        st.markdown("#### 2. Double approche")
        st.write(
            "Évaluation parallèle par un **moteur de 13 règles expertes** (score 0–100) "
            "et par un **modèle de Machine Learning** entraîné sans fuite de données."
        )
    with c3:
        st.markdown("#### 3. Décision & Traçabilité")
        st.write(
            "Classification en 3 catégories (**Légitime**, **Suspecte**, **Malveillante**), "
            "score de risque final explicable, sauvegarde SQLite et exports CSV/PDF."
        )

    st.divider()
    st.markdown(
        "Utilisez le menu latéral à gauche pour accéder à **Analyse URL**, "
        "**Tableau de bord**, **Comparaison**, **Historique**, **Rapports** et **À propos**."
    )


if __name__ == "__main__":
    main()
