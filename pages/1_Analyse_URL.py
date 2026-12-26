"""Page d'analyse unitaire d'une URL."""

from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from src.risk_scoring import analyze_url

st.set_page_config(page_title="Analyse URL — PhishGuard", page_icon="🔍", layout="wide")


def _render_risk_gauge(score: int, level: str) -> go.Figure:
    """Construit une jauge Plotly pour le score de risque final (0 à 100)."""
    bar_color = "#2e7d32" if score < 30 else ("#ed6c02" if score < 60 else "#d32f2f")
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            title={"text": f"Score de risque ({level})"},
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": bar_color},
                "steps": [
                    {"range": [0, 29], "color": "#e8f5e9"},
                    {"range": [30, 59], "color": "#fff3e0"},
                    {"range": [60, 100], "color": "#ffebee"},
                ],
            },
        )
    )
    fig.update_layout(height=260, margin=dict(l=20, r=20, t=50, b=10))
    return fig


def _save_to_history(result: dict) -> None:
    """Enregistre l'analyse dans SQLite si le module database est disponible."""
    try:
        from src.database import init_db, save_analysis

        init_db()
        save_analysis(result)
    except ImportError:
        pass
    except Exception as exc:
        st.warning(f"Impossible d'enregistrer l'analyse en base : {exc}")


def main() -> None:
    st.title("🔍 Analyse statique d'une URL")
    st.caption(
        "L'URL saisie est analysée localement sans aucune connexion réseau et "
        "neutralisée à l'affichage."
    )

    url_input = st.text_input(
        "URL à analyser",
        placeholder="Exemple : https://www.exemple.com/connexion",
        max_chars=2048,
    )

    if st.button("Analyser", type="primary"):
        if not url_input.strip():
            st.warning("Veuillez saisir une URL avant de lancer l'analyse.")
            return

        try:
            result = analyze_url(url_input)
        except ValueError as exc:
            st.error(f"URL invalide : {exc}")
            return

        _save_to_history(result)

        st.markdown(f"**URL analysée (neutralisée) :** `{result['url_neutralisee']}`")

        cls = result["classification_finale"]
        if cls == "Malveillante":
            st.error(f"🚨 Classification finale : **{cls}**")
        elif cls == "Suspecte":
            st.warning(f"⚠️ Classification finale : **{cls}** (catégorie opérationnelle de vigilance)")
        else:
            st.success(f"✅ Classification finale : **{cls}**")

        col_gauge, col_metrics = st.columns([1, 1.3])
        with col_gauge:
            st.plotly_chart(
                _render_risk_gauge(result["score_risque_final"], result["niveau_risque"]),
                use_container_width=True,
            )

        with col_metrics:
            m1, m2, m3 = st.columns(3)
            m1.metric("Score Règles", f"{result['score_regles']} / 100")
            proba_str = (
                f"{result['proba_ml'] * 100:.1f} %"
                if result["proba_ml"] is not None
                else "Non dispo."
            )
            m2.metric("Probabilité ML", proba_str)
            m3.metric("Classification ML", result["classification_ml"])

            st.info(f"**Justification :** {result['raison_decision']}")
            st.markdown(f"**Recommandation de sécurité :** {result['recommandation']}")

            if result["proba_ml"] is None:
                st.caption(
                    "Note : le modèle ML n'est pas encore chargé ; l'évaluation "
                    "repose actuellement sur le moteur de règles."
                )

        st.divider()
        st.subheader("Indicateurs détectés par le moteur de règles")
        if result["regles_declenchees"]:
            rules_df = pd.DataFrame(result["regles_declenchees"])[
                ["id", "famille", "gravite", "points", "description", "explication"]
            ]
            st.dataframe(rules_df, use_container_width=True, hide_index=True)
        else:
            st.success("Aucune règle de risque déclenchée.")

        with st.expander("Détail des 20 caractéristiques techniques extraites"):
            feat_df = pd.DataFrame(
                [{"Caractéristique": k, "Valeur": v} for k, v in result["features"].items()]
            )
            st.dataframe(feat_df, use_container_width=True, hide_index=True)


if __name__ == "__main__":
    main()
