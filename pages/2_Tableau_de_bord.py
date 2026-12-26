"""Page Tableau de bord global des analyses."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

st.set_page_config(page_title="Tableau de bord — PhishGuard", page_icon="📊", layout="wide")


def main() -> None:
    st.title("📊 Tableau de bord")

    try:
        from src.database import get_all_analyses, get_statistics, init_db

        init_db()
        stats = get_statistics()
        rows = get_all_analyses()
    except ImportError:
        st.info("Le module de base de données SQLite sera activé à la Phase 10.")
        return

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total des analyses", stats["total"])
    c2.metric("Légitimes", stats["legitime"])
    c3.metric("Suspectes", stats["suspecte"])
    c4.metric("Malveillantes", stats["malveillante"])

    if not rows:
        st.info("Aucune analyse enregistrée pour le moment. Analysez une URL pour alimenter le tableau de bord.")
        return

    df = pd.DataFrame(rows)
    df["date_jour"] = pd.to_datetime(df["date_analyse"]).dt.date

    col_left, col_right = st.columns(2)
    with col_left:
        dist_df = (
            df["classification_finale"]
            .value_counts()
            .rename_axis("Classification")
            .reset_index(name="Nombre")
        )
        fig_pie = px.pie(
            dist_df,
            names="Classification",
            values="Nombre",
            title="Répartition des classifications",
            color="Classification",
            color_discrete_map={
                "Légitime": "#2e7d32",
                "Suspecte": "#ed6c02",
                "Malveillante": "#d32f2f",
            },
        )
        st.plotly_chart(fig_pie, use_container_width=True)

    with col_right:
        evol_df = df.groupby(["date_jour", "classification_finale"]).size().reset_index(name="Analyses")
        fig_line = px.bar(
            evol_df,
            x="date_jour",
            y="Analyses",
            color="classification_finale",
            title="Évolution des analyses par jour",
            color_discrete_map={
                "Légitime": "#2e7d32",
                "Suspecte": "#ed6c02",
                "Malveillante": "#d32f2f",
            },
        )
        st.plotly_chart(fig_line, use_container_width=True)


if __name__ == "__main__":
    main()
