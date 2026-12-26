# Documentation du Dataset et Prévention du Data Leakage

## 1. Provenance des données (`data/raw/dataset_raw.csv`)

Le jeu de données initial a été constitué via `src/dataset_loader.py` à partir de deux sources publiques :
- **OpenPhish** (`https://openphish.com/feed.txt`) : `300` URLs de phishing actives confirmées (label `1`, `original_label = openphish_phishing`).
- **Tranco** (`https://tranco-list.eu/top-1m.csv.zip`) : `1 000` domaines légitimes parmi les plus populaires (label `0`, `original_label = tranco_top_domain`).

Total brut : **`1 300` URLs** (`1 000` légitimes, `300` malveillantes).

## 2. Procédure de nettoyage (`src/preprocessing.py`)

1. Suppression des valeurs nulles et validation syntaxique via `validate_url()`.
2. Normalisation prudente (`normalize_url_preserving_features`) : suppression des espaces de bord, mise en minuscules du schéma et du nom d'hôte uniquement, conservation de la casse du chemin et des paramètres.
3. Suppression des URLs ambiguës (présentes avec les deux labels `0` et `1`) et déduplication exacte sur `url_normalized`.
4. Résultat après nettoyage : `1 300` URLs valides sur `1 088` domaines enregistrés uniques.

## 3. Séparation anti-fuite par domaine

Un piège fréquent en détection de phishing consiste à faire un `train_test_split` aléatoire simple : plusieurs URLs d'un même domaine se retrouvent alors à la fois dans l'entraînement et dans le test, ce qui gonfle artificiellement les scores.

PhishGuard utilise `stratified_group_split()` groupé par **domaine enregistré** (`domain_group`) :
- **Train** : `846` URLs (`699` légitimes, `147` malveillantes, `762` domaines uniques).
- **Validation** : `269` URLs (`151` légitimes, `118` malveillantes, `163` domaines uniques).
- **Test indépendant** : `185` URLs (`150` légitimes, `35` malveillantes, `163` domaines uniques).

Les trois ensembles sont strictement disjoints en domaines (`assert set(train["domain_group"]).isdisjoint(set(test["domain_group"]))`).

## 4. Limites connues du dataset actuel

- **Biais de structure des URLs légitimes** : les URLs construites depuis Tranco pointent vers la racine (`https://www.<domaine>/`), alors que les URLs OpenPhish contiennent souvent des chemins profonds. Enrichir `data/raw/` avec un dataset public contenant des URLs légitimes avec chemins et paramètres (ex. Kaggle vérifié) réduira ce biais.
- **Déséquilibre de classes** : `1 000` légitimes vs `300` malveillantes, compensé dans l'entraînement par `class_weight="balanced"`.
