# PhishGuard

**Application intelligente de détection et d'analyse statique des URLs malveillantes**  
Mini-projet universitaire individuel — ING4-SSIR-S-A (Semestre 1, 2026/2027)

---

## Présentation

PhishGuard analyse une URL **sans jamais l'ouvrir ni effectuer de requête HTTP ou DNS**.  
L'application combine :
- Une extraction statique de caractéristiques lexicales et structurelles (`url_features.py`)
- Un moteur de règles explicable et pondéré (`rules_engine.py`)
- Des modèles de Machine Learning entraînés avec Scikit-learn (`model_training.py`)
- Une couche décisionnelle produisant une classification en 3 catégories (**Légitime**, **Suspecte**, **Malveillante**) et un score de risque de **0 à 100** (`risk_scoring.py`)
- Une interface interactive Streamlit avec tableau de bord Plotly, historique SQLite et exports CSV/PDF.

---

## Installation sous Windows 11

### 1. Prérequis
- Python 3.10+ (recommandé)
- PowerShell ou Terminal Windows

### 2. Création de l'environnement virtuel
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Installation des dépendances
```powershell
pip install -r requirements.txt
```

---

## Lancement de l'application

```powershell
streamlit run app.py
```

## Exécution des tests unitaires

```powershell
pytest tests/
```
