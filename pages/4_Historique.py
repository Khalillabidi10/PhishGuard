"""Page Historique des analyses enregistrées dans SQLite."""

from __future__ import annotations

import pandas as pd
import streamlit as st

st.set_page_config(page_title="Historique — PhishGuard", page_icon="📜", layout="wide")


def main() -> None:
    st.title("📜 Historique des analyses")

    try:
        from src.database import delete_analysis, get_all_analyses, init_db
    except ImportError:
        st.info("Le module de base de données SQLite sera activé à la Phase 10.")
        return

    init_db()
    rows = get_all_analyses()
    if not rows:
        st.info("Aucune analyse enregistrée.")
        return

    df = pd.DataFrame(rows)

    col_search, col_filter = st.columns([2, 1])
    search_term = col_search.text_input("Rechercher une URL", "")
    cls_filter = col_filter.multiselect(
        "Filtrer par classification",
        options=["Légitime", "Suspecte", "Malveillante"],
        default=["Légitime", "Suspecte", "Malveillante"],
    )

    filtered = df[df["classification_finale"].isin(cls_filter)]
    if search_term.strip():
        filtered = filtered[filtered["url"].str.contains(search_term.strip(), case=False, na=False)]

    st.dataframe(
        filtered[
            [
                "id",
                "url",
                "date_analyse",
                "classification_finale",
                "classification_regles",
                "classification_ml",
                "score_regles",
                "score_risque_final",
            ]
        ],
        use_container_width=True,
        hide_index=True,
    )

    st.divider()
    col_del1, col_del2 = st.columns([1, 3])
    selected_id = col_del1.number_input("ID de l'analyse à inspecter / supprimer", min_value=1, step=1)
    selected_row = df[df["id"] == selected_id]
    if not selected_row.empty:
        row = selected_row.iloc[0]
        with st.expander(f"Détails de l'analyse #{selected_id}", expanded=True):
            st.write(f"**URL (neutralisée) :** `{row['url']}`")
            st.write(f"**Indicateurs :** {row['indicateurs']}")
            st.write(f"**Recommandation :** {row['recommandation']}")
        if col_del2.button("Supprimer cette analyse", type="secondary"):
            delete_analysis(int(selected_id))
            st.success(f"Analyse #{selected_id} supprimée.")
            st.rerun()


if __name__ == "__main__":
    main()
