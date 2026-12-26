"""Page de comparaison scientifique : Moteur de règles vs Machine Learning."""

from __future__ import annotations

import json

import pandas as pd
import plotly.express as px
import streamlit as st

from config.settings import DATA_PROCESSED_DIR, EVALUATION_RESULTS_PATH

st.set_page_config(page_title="Comparaison — PhishGuard", page_icon="⚖️", layout="wide")


def _plot_confusion_matrix(cm: list[list[int]], title: str):
    fig = px.imshow(
        cm,
        labels=dict(x="Prédit", y="Vérité terrain", color="Effectif"),
        x=["Légitime (0)", "Malveillante (1)"],
        y=["Légitime (0)", "Malveillante (1)"],
        text_auto=True,
        color_continuous_scale="Blues",
        title=title,
    )
    fig.update_layout(height=360)
    return fig


def main() -> None:
    st.title("⚖️ Comparaison scientifique : Règles vs Machine Learning")

    if not EVALUATION_RESULTS_PATH.exists():
        st.warning("Aucun résultat d'évaluation trouvé. Exécutez d'abord l'évaluation sur le jeu de test.")
        return

    with open(EVALUATION_RESULTS_PATH, "r", encoding="utf-8") as f:
        eval_data = json.load(f)

    test_info = eval_data["test_set"]
    st.info(
        f"**Jeu de test indépendant :** {test_info['total']} URLs "
        f"({test_info['legitime_0']} légitimes, {test_info['malveillante_1']} malveillantes) "
        "— aucune donnée de test n'a servi à entraîner le modèle ni à régler les règles."
    )

    rows = []
    reg_m = eval_data["regles"]["metrics"]
    rows.append({
        "Approche": "Moteur de règles",
        "Accuracy": reg_m["accuracy"],
        "Precision": reg_m["precision"],
        "Recall": reg_m["recall"],
        "F1-score": reg_m["f1_score"],
        "FPR": reg_m["fpr"],
        "Faux Positifs (FP)": reg_m["fp"],
        "Faux Négatifs (FN)": reg_m["fn"],
    })

    if eval_data.get("ml_status") == "disponible" and eval_data.get("ml"):
        ml_m = eval_data["ml"]["metrics"]
        rows.append({
            "Approche": f"ML ({eval_data['ml']['model_name']})",
            "Accuracy": ml_m["accuracy"],
            "Precision": ml_m["precision"],
            "Recall": ml_m["recall"],
            "F1-score": ml_m["f1_score"],
            "FPR": ml_m["fpr"],
            "Faux Positifs (FP)": ml_m["fp"],
            "Faux Négatifs (FN)": ml_m["fn"],
        })
    else:
        st.warning(f"Résultats ML non disponibles : {eval_data.get('ml_error', '')}")

    comp_df = pd.DataFrame(rows)
    st.subheader("Tableau comparatif des métriques")
    st.dataframe(comp_df, use_container_width=True, hide_index=True)

    melted = comp_df.melt(
        id_vars=["Approche"],
        value_vars=["Accuracy", "Precision", "Recall", "F1-score", "FPR"],
        var_name="Métrique",
        value_name="Valeur",
    )
    fig_bar = px.bar(
        melted,
        x="Métrique",
        y="Valeur",
        color="Approche",
        barmode="group",
        range_y=[0, 1.05],
        title="Comparaison des performances sur le jeu de test",
    )
    st.plotly_chart(fig_bar, use_container_width=True)

    col1, col2 = st.columns(2)
    with col1:
        st.plotly_chart(
            _plot_confusion_matrix(reg_m["confusion_matrix"], "Matrice de confusion — Règles"),
            use_container_width=True,
        )
    with col2:
        if eval_data.get("ml_status") == "disponible" and eval_data.get("ml"):
            st.plotly_chart(
                _plot_confusion_matrix(
                    eval_data["ml"]["metrics"]["confusion_matrix"],
                    f"Matrice de confusion — {eval_data['ml']['model_name']}",
                ),
                use_container_width=True,
            )

    st.caption(eval_data["regles"]["note_classe_suspecte"])

    val_path = DATA_PROCESSED_DIR / "training_validation_results.json"
    if val_path.exists():
        with open(val_path, "r", encoding="utf-8") as f:
            val_data = json.load(f)
        st.subheader("Sélection du modèle sur le jeu de validation")
        val_rows = [{"Modèle": name, **m} for name, m in val_data["validation_results"].items()]
        st.dataframe(pd.DataFrame(val_rows), use_container_width=True, hide_index=True)


if __name__ == "__main__":
    main()
