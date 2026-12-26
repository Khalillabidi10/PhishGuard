"""Page À propos : architecture, méthodologie et limites du système."""

from __future__ import annotations

import streamlit as st

st.set_page_config(page_title="À propos — PhishGuard", page_icon="ℹ️", layout="wide")


def main() -> None:
    st.title("ℹ️ À propos de PhishGuard")

    st.markdown(
        """
### Contexte académique
**PhishGuard** est un mini-projet universitaire individuel réalisé dans le cadre du cursus
**ING4-SSIR-S-A (2026/2027)**.

### Technologies utilisées
- **Interface & Visualisation** : Streamlit, Plotly
- **Analyse & Machine Learning** : Python 3, Pandas, NumPy, Scikit-learn, `urllib.parse`, `re`, `tldextract`, `joblib`
- **Persistance & Exports** : SQLite, ReportLab

### Méthodologie & Classe « Suspecte »
- Les modèles de Machine Learning sont entraînés uniquement sur des labels fiables binaires (**Légitime** vs **Malveillante**) avec une séparation stratifiée par domaine pour éviter toute fuite de données (*data leakage*).
- La classe **Suspecte** est une **catégorie opérationnelle de décision** : elle regroupe les URLs situées dans la zone d'incertitude du modèle ou présentant un désaccord entre le moteur de règles et le modèle ML.
- L'utilisation du protocole **HTTPS** est traitée comme une simple caractéristique descriptive et **jamais** comme une preuve de légitimité.

### Limites du système
- L'analyse étant **100 % statique** (sans requête HTTP/DNS pour garantir la sécurité), le contenu réel de la page, les certificats TLS ou l'âge du nom de domaine ne sont pas inspectés.
- Une URL courte ou hébergée sur un service légitime compromis peut contourner les règles lexicales simples.
"""
    )


if __name__ == "__main__":
    main()
