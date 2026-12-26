# Guide d'utilisation, d'entraînement et de test — PhishGuard

Ce guide regroupe les commandes principales pour préparer les données, entraîner le modèle de Machine Learning, lancer l'application Streamlit et tester PhishGuard sous Windows 11.

---

## 1. Entraînement du modèle ML et évaluation comparative

*(Depuis la racine du projet `PhishGuard/` dans PowerShell)*

### 1.1 (Optionnel) Collecte et préparation du dataset
Télécharge les flux publics (`OpenPhish` et `Tranco`), nettoie les URLs et génère les ensembles disjoints par domaine (`train.csv`, `val.csv`, `test.csv`) dans `data/processed/` :

```powershell
.\.venv\Scripts\python.exe -c "from src.dataset_loader import build_raw_dataset; from src.preprocessing import prepare_and_save_datasets; df, prov = build_raw_dataset(); print(prepare_and_save_datasets(df, prov))"
```

### 1.2 Entraînement et sélection du meilleur modèle
Entraîne **Logistic Regression**, **Decision Tree** et **Random Forest** sur `train.csv`, sélectionne le meilleur sur `val.csv` et le sauvegarde dans `models/phishing_model.pkl` :

```powershell
.\.venv\Scripts\python.exe -c "from src.model_training import train_and_select_model; print(train_and_select_model())"
```

### 1.3 Évaluation scientifique (Règles vs ML)
Compare équitablement le moteur de règles et le meilleur modèle ML sur le jeu de test indépendant `test.csv` et met à jour `data/processed/evaluation_results.json` :

```powershell
.\.venv\Scripts\python.exe -c "from src.evaluation import compare_rules_and_ml_on_test; print(compare_rules_and_ml_on_test())"
```

---

## 2. Lancement de l'application Streamlit

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

L'interface s'ouvre par défaut sur `http://localhost:8501`.

### Exécution des tests unitaires

```powershell
.\.venv\Scripts\python.exe -m pytest tests/ -v
```

---

## 3. URLs de test synthétiques (à copier-coller dans « Analyse URL »)

### Légitimes (Risque faible — `0 à 29`)
- `https://www.univ-paris.fr/formations/informatique`
- `https://docs.python.org/3/library/urllib.parse.html`
- `https://www.example.com/login` *(vérifie que le mot `login` seul ne suffit pas à classer l'URL comme malveillante)*

### Suspectes (Vigilance / Zone grise)
- `http://bit.ly/3xYzAbC` *(raccourcisseur masquant la destination + HTTP)*
- `http://auth.cloud.verify.exemple-portail.net/account` *(sous-domaines excessifs + mot-clé + HTTP)*
- `http://exemple-service.com/redirect?next=%2Flogin%2Fauth%20test` *(encodage `%XX` multiple + HTTP)*

### Malveillantes (Risque élevé — `60 à 100`)
- `http://192.168.1.45:8080/secure/login/verify/paypal.com/@redirect%20%2F` *(IP + port inhabituel + `@` + typosquatting + mots suspects)*
- `https://www.paypa1-secure-login.com/verify/account/update?id=1234567890` *(montre que HTTPS n'empêche pas la détection)*
- `http://secure.login.apple.com.evil-domain.xyz/signin/confirm/password` *(usurpation de marque dans les sous-domaines)*

### Invalides / dangereuses (Rejetées avant analyse)
- `javascript:alert(1)`
- `data:text/html,<script>alert(1)</script>`
- `https://exemple.com/url avec espace`
