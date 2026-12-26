# Architecture de PhishGuard

## 1. Principes directeurs

PhishGuard repose sur trois principes d'architecture :
1. **Analyse 100 % statique et hors-ligne** : aucune requête HTTP, aucune résolution DNS et aucune exécution de script distant n'est effectuée lors de l'analyse d'une URL.
2. **Séparation stricte des responsabilités** :
   - `config/` : constantes, seuils et pondérations centralisés (`settings.py`).
   - `src/` : logique métier pure, indépendante de l'interface graphique.
   - `app.py` et `pages/` : interface utilisateur Streamlit et visualisations Plotly.
   - `tests/` : tests unitaires automatisés avec `pytest`.
3. **Sécurité par conception** : validation des entrées (`MAX_URL_LENGTH = 2048`, blocage des schémas `javascript:`, `data:`, `vbscript:`, `file:`), neutralisation systématique des URLs (`hxxp://`, `[.]`) et requêtes SQLite paramétrées.

## 2. Arborescence du projet

```text
PhishGuard/
├── app.py                      # Accueil Streamlit et KPIs globaux
├── requirements.txt            # Dépendances Python
├── config/settings.py          # Configuration centralisée
├── data/
│   ├── raw/                    # Datasets bruts (dataset_raw.csv)
│   ├── processed/              # train.csv, val.csv, test.csv, rapports JSON
│   └── phishguard.db           # Base SQLite locale (créée à l'exécution)
├── models/phishing_model.pkl   # Modèle ML sauvegardé via joblib
├── src/
│   ├── url_features.py         # Validation, neutralisation et 20 features statiques
│   ├── rules_engine.py         # 13 règles expertes et plafonds par famille
│   ├── dataset_loader.py       # Chargement CSV / collecte OpenPhish & Tranco
│   ├── preprocessing.py        # Nettoyage et split stratifié par domaine
│   ├── model_training.py       # Entraînement & sélection (LR, DT, RF)
│   ├── model_prediction.py     # Inférence ML
│   ├── evaluation.py           # Métriques et comparaison Règles vs ML
│   ├── risk_scoring.py         # Fusion décisionnelle et score 0–100
│   ├── database.py             # CRUD SQLite
│   └── report_generator.py     # Exports CSV et PDF (ReportLab)
├── pages/                      # 6 pages Streamlit
└── tests/                      # 23 tests unitaires
```

## 3. Flux de données

### Pipeline hors-ligne (préparation et évaluation)
1. `dataset_loader.py` constitue `data/raw/dataset_raw.csv` avec traçabilité des sources.
2. `preprocessing.py` nettoie les URLs, extrait les domaines enregistrés et effectue un split stratifié par domaine (`train.csv`, `val.csv`, `test.csv`).
3. `model_training.py` entraîne Logistic Regression, Decision Tree et Random Forest sur `train.csv` et sélectionne le meilleur modèle sur `val.csv`.
4. `evaluation.py` compare équitablement le moteur de règles et le meilleur modèle ML sur le même jeu de test indépendant `test.csv`.

### Pipeline temps réel (interface Streamlit)
1. Saisie de l'URL dans `pages/1_Analyse_URL.py`.
2. `validate_url()` puis `extract_features()` dans `src/url_features.py`.
3. Exécution parallèle de `evaluate_rules_from_features()` et `predict_from_features()` (si le modèle ML est disponible).
4. `compute_final_decision()` produit la classification finale, le score de risque `0–100` et la recommandation.
5. `save_analysis()` enregistre l'analyse neutralisée dans SQLite (`data/phishguard.db`).
